#
# VULNEX -Universal Security Visualization Library-
#
# File: make_cvss4_fixture.py
# Author: Simon Roses Femerling
# Created: 2026-11-30
# Last Modified: 2026-11-30
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Write tests/golden/cvss4_scores.json: CVSS 4.0 vectors and their reference scores.

The scores come from Red Hat's ``cvss`` package, an implementation of the
FIRST CVSS 4.0 calculator, so ``tests/test_cvss4.py`` checks usecvislib's
own implementation against an independent one. ``cvss`` is only needed to
regenerate the file (``pip install cvss``), not by the library or its tests.

    python scripts/make_cvss4_fixture.py

The vectors are a fixed random sample (base only; with exploit maturity;
with every threat and environmental metric) plus a few named cases.
"""

import json
import random
from pathlib import Path

from cvss import CVSS4

OUT = Path(__file__).resolve().parent.parent / "tests" / "golden" / "cvss4_scores.json"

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


def main() -> None:
    rnd = random.Random(40)  # noqa: S311 - a fixed sample of test vectors, not security
    vectors = list(NAMED)
    for groups, count in (([BASE], 400), ([BASE, THREAT], 200), ([BASE, THREAT, ENVIRONMENTAL], 400)):
        vectors += [sample(rnd, groups) for _ in range(count)]
    vectors = list(dict.fromkeys(vectors))  # drop repeats, keep the order
    scores = [{"vector": v, "score": float(CVSS4(v).base_score)} for v in vectors]
    OUT.write_text("[\n" + ",\n".join(json.dumps(entry) for entry in scores) + "\n]\n", encoding="utf-8")
    print(f"{OUT.relative_to(OUT.parents[2])}: {len(scores)} vectors")


if __name__ == "__main__":
    main()
