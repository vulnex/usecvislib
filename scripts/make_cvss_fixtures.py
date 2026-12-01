#
# VULNEX -Universal Security Visualization Library-
#
# File: make_cvss_fixtures.py
# Author: Simon Roses Femerling
# Created: 2026-11-30
# Last Modified: 2026-11-30
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Write CVSS vectors and their reference scores for the tests.

- tests/golden/cvss4_scores.json: CVSS 4.0 (tests/test_cvss4.py and the web
  UI's frontend/src/utils/cvss4.test.js)
- tests/golden/cvss3_scores.json: CVSS 3.0 and 3.1, base and temporal
  (tests/test_cvss.py)

The scores come from Red Hat's ``cvss`` package, an implementation of the
FIRST calculators, so the tests check usecvislib's own implementation
against an independent one. ``cvss`` is only needed to regenerate the
files (``pip install cvss``), not by the library or its tests.

    python scripts/make_cvss_fixtures.py

The vectors are fixed random samples plus a few named cases.
"""

import json
import random
from pathlib import Path

from cvss import CVSS3, CVSS4

GOLDEN = Path(__file__).resolve().parent.parent / "tests" / "golden"

BASE = {
    "AV": "NALP",
    "AC": "LH",
    "AT": "NP",
    "PR": "NLH",
    "UI": "NPA",
    "VC": "HLN",
    "VI": "HLN",
    "VA": "HLN",
    "SC": "HLN",
    "SI": "HLN",
    "SA": "HLN",
}
THREAT = {"E": "XAPU"}
ENVIRONMENTAL = {
    "CR": "XHML",
    "IR": "XHML",
    "AR": "XHML",
    "MAV": "XNALP",
    "MAC": "XLH",
    "MAT": "XNP",
    "MPR": "XNLH",
    "MUI": "XNPA",
    "MVC": "XHLN",
    "MVI": "XHLN",
    "MVA": "XHLN",
    "MSC": "XHLN",
    "MSI": "XSHLN",
    "MSA": "XSHLN",
}

NAMED = [
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # 9.3
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",  # 10.0
    "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # 8.5
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",  # no impact: 0.0
    "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",  # lowest classes
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U",
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P",
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/MSI:S/MSA:S",  # safety
    "CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:H/SA:N",  # AV:P is EQ1 level 2
]


def sample(rnd: random.Random, groups: list[dict[str, str]]) -> str:
    vector = "CVSS:4.0"
    for group in groups:
        for metric, values in group.items():
            value = rnd.choice(values)
            if value != "X":
                vector += f"/{metric}:{value}"
    return vector


BASE3 = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}
TEMPORAL3 = {"E": "XUPFH", "RL": "XOTWU", "RC": "XURC"}

NAMED3 = [
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",  # 10.0
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 9.8
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C",  # a typical advisory
    # 10.0 x 0.92 is 9.200000000000001 in floating point: Roundup keeps 9.2
    "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/RC:U",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/RC:U",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N/E:H/RL:U/RC:C",  # no impact: 0.0
]


def sample3(rnd: random.Random, version: str, temporal: bool) -> str:
    vector = f"CVSS:{version}" + "".join(f"/{metric}:{rnd.choice(values)}" for metric, values in BASE3.items())
    if temporal:
        for metric, values in TEMPORAL3.items():
            value = rnd.choice(values)
            if value != "X" or rnd.random() < 0.5:  # X written out or left out
                vector += f"/{metric}:{value}"
    return vector


def write(name: str, scores: list[dict]) -> None:
    out = GOLDEN / name
    out.write_text("[\n" + ",\n".join(json.dumps(entry) for entry in scores) + "\n]\n", encoding="utf-8")
    print(f"tests/golden/{name}: {len(scores)} vectors")


def main() -> None:
    rnd = random.Random(40)  # noqa: S311 - a fixed sample of test vectors, not security
    vectors = list(NAMED)
    for groups, count in (([BASE], 400), ([BASE, THREAT], 200), ([BASE, THREAT, ENVIRONMENTAL], 400)):
        vectors += [sample(rnd, groups) for _ in range(count)]
    vectors = list(dict.fromkeys(vectors))  # drop repeats, keep the order
    write("cvss4_scores.json", [{"vector": v, "score": float(CVSS4(v).base_score)} for v in vectors])

    rnd = random.Random(31)  # noqa: S311 - a fixed sample of test vectors, not security
    vectors = list(NAMED3)
    for version in ("3.0", "3.1"):
        vectors += [sample3(rnd, version, temporal=False) for _ in range(150)]
        vectors += [sample3(rnd, version, temporal=True) for _ in range(350)]
    vectors = list(dict.fromkeys(vectors))
    write(
        "cvss3_scores.json",
        [{"vector": v, "base": float(CVSS3(v).base_score), "score": float(CVSS3(v).temporal_score)} for v in vectors],
    )


if __name__ == "__main__":
    main()
