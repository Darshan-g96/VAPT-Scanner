"""CVSS v4.0 base scoring.

Scoring tables and interpolation logic are derived from the FIRST CVSS v4.0
reference implementation (BSD-2-Clause):
https://github.com/FIRSTdotorg/cvss-v4-calculator

Only Base metrics are emitted (CVSS-B). Threat and Environmental metrics are
left Not Defined, as this scanner has no reliable threat-intelligence or asset
criticality data. A score is marked ``provisional`` whenever impact or
prerequisites were not independently demonstrated by evidence.
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

LOOKUP: Dict[str, float] = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5,
    "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5,
    "010100": 9.5, "010101": 9.1, "010110": 9, "010111": 8.3, "010120": 8.4, "010121": 7.1,
    "010200": 9.2, "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
    "011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3,
    "011100": 9.2, "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121": 5.9,
    "011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5, "011221": 3,
    "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9,
    "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3,
    "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7,
    "110100": 9, "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1, "110121": 5.3,
    "110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3,
    "111000": 8.9, "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8,
    "111100": 7.4, "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
    "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4, "111221": 1.6,
    "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8, "112111": 2.6, "112121": 1.5,
    "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4,
    "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6, "210021": 5,
    "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4, "210120": 4.1, "210121": 2,
    "210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2, "210221": 1.1,
    "211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1,
    "211100": 6.1, "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9,
    "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2,
    "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5,
    "212201": 1, "212211": 0.3, "212221": 0.1,
}

MAX_COMPOSED: Dict[str, Any] = {
    "eq1": {
        "0": ["AV:N/PR:N/UI:N/"],
        "1": ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        "2": ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    "eq2": {"0": ["AC:L/AT:N/"], "1": ["AC:H/AT:N/", "AC:L/AT:P/"]},
    "eq3": {
        "0": {
            "0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            "1": ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"],
        },
        "1": {
            "0": ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
            "1": [
                "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
            ],
        },
        "2": {"1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]},
    },
    "eq4": {
        "0": ["SC:H/SI:S/SA:S/"], "1": ["SC:H/SI:H/SA:H/"], "2": ["SC:L/SI:L/SA:L/"],
    },
    "eq5": {"0": ["E:A/"], "1": ["E:P/"], "2": ["E:U/"]},
}

MAX_SEVERITY: Dict[str, Any] = {
    "eq1": {"0": 1, "1": 4, "2": 5},
    "eq2": {"0": 1, "1": 2},
    "eq3eq6": {"0": {"0": 7, "1": 6}, "1": {"0": 8, "1": 8}, "2": {"1": 10}},
    "eq4": {"0": 6, "1": 5, "2": 4},
    "eq5": {"0": 1, "1": 1, "2": 1},
}

LEVELS: Dict[str, Dict[str, float]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

BASE_ORDER = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
FULL_ORDER = BASE_ORDER + ["E", "CR", "IR", "AR"]

CONFIRMED_CATEGORIES = frozenset({
    "injection_sqli", "injection_cmdi", "xss", "access_control",
    "jwt_auth", "uploads", "authentication", "denial_of_service",
    "api_authorization", "api_property_authorization", "api_business_flow",
    "api_inventory", "api_injection", "api_authentication",
})

CATEGORY_PROFILES: Dict[str, Dict[str, str]] = {
    "injection_sqli": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "H", "VA": "H", "SC": "N", "SI": "N", "SA": "N"},
    "injection_cmdi": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "H", "VA": "H", "SC": "H", "SI": "H", "SA": "H"},
    "injection_other": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "xss": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "A", "VC": "L", "VI": "L", "VA": "N", "SC": "L", "SI": "L", "SA": "N"},
    "access_control": {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N", "VC": "H", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "authentication": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "jwt_auth": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "uploads": {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N", "VC": "H", "VI": "H", "VA": "H", "SC": "N", "SI": "N", "SA": "N"},
    "tls": {"AV": "N", "AC": "H", "AT": "P", "PR": "N", "UI": "P", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "headers_cookies": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P", "VC": "L", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "rate_limiting": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "N", "VI": "N", "VA": "L", "SC": "N", "SI": "N", "SA": "N"},
    "information_disclosure": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "L", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "open_redirect": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "ssrf": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "L", "VA": "N", "SC": "L", "SI": "N", "SA": "N"},
    "business_logic": {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N", "VC": "L", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "insecure_storage": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P", "VC": "L", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "source_secret": {"AV": "N", "AC": "H", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "vulnerable_dependency": {"AV": "N", "AC": "H", "AT": "N", "PR": "N", "UI": "N", "VC": "L", "VI": "L", "VA": "L", "SC": "N", "SI": "N", "SA": "N"},
    "denial_of_service": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "N", "VI": "N", "VA": "H", "SC": "N", "SI": "N", "SA": "N"},
    "misconfiguration": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "N", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "api_authorization": {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N", "VC": "H", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "api_authentication": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "api_property_authorization": {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N", "VC": "L", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "api_resource_consumption": {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N", "VC": "N", "VI": "N", "VA": "L", "SC": "N", "SI": "N", "SA": "N"},
    "api_business_flow": {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N", "VC": "L", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "api_injection": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "api_inventory": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "L", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "api_misconfiguration": {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "api_tool_finding": {"AV": "N", "AC": "H", "AT": "N", "PR": "L", "UI": "N", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    # v1.5.0 infrastructure categories remain provisional at validation time;
    # these profiles only prevent an all-zero "misconfiguration" fallback from
    # hiding the contextual impact of a review observation.
    "infrastructure_tls": {"AV": "N", "AC": "H", "AT": "P", "PR": "N", "UI": "P", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "cloud_posture": {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "container_posture": {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "infrastructure_tool": {"AV": "N", "AC": "H", "AT": "N", "PR": "L", "UI": "N", "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
    "infrastructure_secret": {"AV": "N", "AC": "H", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"},
}


def _metric(selected: Dict[str, str], name: str) -> str:
    value = selected.get(name, "X")
    if name == "E" and value == "X":
        return "A"
    if name in ("CR", "IR", "AR") and value == "X":
        return "H"
    modified = selected.get("M" + name, "X")
    if modified not in (None, "X", ""):
        return modified
    return value


def _macro_vector(selected: Dict[str, str]) -> str:
    av, pr, ui = (_metric(selected, m) for m in ("AV", "PR", "UI"))
    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and not (av == "N" and pr == "N" and ui == "N") and av != "P":
        eq1 = "1"
    else:
        eq1 = "2"

    ac, at = (_metric(selected, m) for m in ("AC", "AT"))
    eq2 = "0" if ac == "L" and at == "N" else "1"

    vc, vi, va = (_metric(selected, m) for m in ("VC", "VI", "VA"))
    if vc == "H" and vi == "H":
        eq3 = "0"
    elif (vc == "H" or vi == "H" or va == "H"):
        eq3 = "1"
    else:
        eq3 = "2"

    msi, msa = (_metric(selected, m) for m in ("MSI", "MSA"))
    sc, si, sa = (_metric(selected, m) for m in ("SC", "SI", "SA"))
    if msi == "S" or msa == "S":
        eq4 = "0"
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = "1"
    else:
        eq4 = "2"

    eq5 = {"A": "0", "P": "1", "U": "2"}.get(_metric(selected, "E"), "0")

    cr, ir, ar = (_metric(selected, m) for m in ("CR", "IR", "AR"))
    high = (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H")
    eq6 = "0" if high else "1"
    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def _extract_metric(metric: str, vector_part: str) -> str:
    marker = metric + ":"
    if marker not in vector_part:
        return ""
    tail = vector_part.split(marker, 1)[1]
    return tail.split("/", 1)[0]


def _round1(value: float) -> float:
    return math.floor(value * 10 + 0.5) / 10


def base_score(selected: Dict[str, str]) -> float:
    """Return the official CVSS v4.0 Base score for a complete metric set."""
    impacts = [_metric(selected, m) for m in ("VC", "VI", "VA", "SC", "SI", "SA")]
    if all(value == "N" for value in impacts):
        return 0.0

    macro = _macro_vector(selected)
    value = LOOKUP.get(macro)
    if value is None:
        return 0.0

    eq1, eq2, eq3, eq4, eq5, eq6 = (int(ch) for ch in macro)

    lower: Dict[str, Optional[float]] = {}
    lower["eq1"] = LOOKUP.get(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    lower["eq2"] = LOOKUP.get(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}")
    if (eq3, eq6) == (1, 1) or (eq3, eq6) == (0, 1):
        lower["eq3eq6"] = LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    elif (eq3, eq6) == (1, 0):
        lower["eq3eq6"] = LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
    elif (eq3, eq6) == (0, 0):
        left = LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        right = LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        candidates = [x for x in (left, right) if x is not None]
        lower["eq3eq6"] = max(candidates) if candidates else None
    else:
        lower["eq3eq6"] = LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6 + 1}")
    lower["eq4"] = LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}")
    lower["eq5"] = LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}")

    maxes = {
        "eq1": MAX_COMPOSED["eq1"][str(eq1)],
        "eq2": MAX_COMPOSED["eq2"][str(eq2)],
        "eq3eq6": MAX_COMPOSED["eq3"][str(eq3)].get(str(eq6), []),
        "eq4": MAX_COMPOSED["eq4"][str(eq4)],
        "eq5": MAX_COMPOSED["eq5"][str(eq5)],
    }
    max_vectors = [
        a + b + c + d + e
        for a in maxes["eq1"] for b in maxes["eq2"] for c in maxes["eq3eq6"]
        for d in maxes["eq4"] for e in maxes["eq5"]
    ]

    selected_values = {name: _metric(selected, name) for name in LEVELS}
    chosen: Optional[Dict[str, float]] = None
    for vector in max_vectors:
        distances = {
            name: LEVELS[name][selected_values[name]] - LEVELS[name][_extract_metric(name, vector)]
            for name in LEVELS
        }
        if all(distance >= -1e-9 for distance in distances.values()):
            chosen = distances
            break
    if chosen is None:
        return _round1(value)

    group_distances = {
        "eq1": sum(chosen[n] for n in ("AV", "PR", "UI")),
        "eq2": sum(chosen[n] for n in ("AC", "AT")),
        "eq3eq6": sum(chosen[n] for n in ("VC", "VI", "VA", "CR", "IR", "AR")),
        "eq4": sum(chosen[n] for n in ("SC", "SI", "SA")),
        "eq5": 0.0,
    }
    max_severity = {
        "eq1": MAX_SEVERITY["eq1"][str(eq1)] * 0.1,
        "eq2": MAX_SEVERITY["eq2"][str(eq2)] * 0.1,
        "eq3eq6": MAX_SEVERITY["eq3eq6"][str(eq3)][str(eq6)] * 0.1,
        "eq4": MAX_SEVERITY["eq4"][str(eq4)] * 0.1,
        "eq5": MAX_SEVERITY["eq5"][str(eq5)] * 0.1,
    }

    normalized: List[float] = []
    for group in ("eq1", "eq2", "eq3eq6", "eq4", "eq5"):
        lower_score = lower[group]
        if lower_score is None:
            continue
        available = value - lower_score
        proportion = group_distances[group] / max_severity[group] if max_severity[group] else 0.0
        normalized.append(available * proportion)
    mean_distance = sum(normalized) / len(normalized) if normalized else 0.0
    return _round1(max(0.0, min(10.0, value - mean_distance)))


def _vector_string(metrics: Dict[str, str]) -> str:
    return "CVSS:4.0/" + "/".join(f"{name}:{metrics[name]}" for name in FULL_ORDER)


def build_cvss(finding: Dict[str, Any], category: str, status: str) -> Dict[str, Any]:
    """Build a CVSS-B record with an explicit provisional flag."""
    profile = dict(CATEGORY_PROFILES.get(category, CATEGORY_PROFILES["misconfiguration"]))
    # Sanitized auth context affects prerequisites; never read raw secrets.
    if "global-header" in str(finding.get("auth_context", "")) or "roles" in str(finding.get("auth_context", "")):
        if profile["PR"] == "N":
            profile["PR"] = "L"
    metrics = dict(profile)
    metrics.update({"E": "X", "CR": "X", "IR": "X", "AR": "X"})
    score = base_score(metrics)
    provisional = status != "CONFIRMED" or category not in CONFIRMED_CATEGORIES
    return {
        "version": "4.0",
        "nomenclature": "CVSS-B",
        "vector": _vector_string(metrics),
        "base_score": score,
        "qualitative": (
            "None" if score == 0 else "Low" if score < 4 else "Medium" if score < 7
            else "High" if score < 9 else "Critical"
        ),
        "provisional": provisional,
        "basis": (
            "Category profile with default Threat/Environmental values; impact was not "
            "independently demonstrated by this scan."
            if provisional else
            "Category profile derived from validated technical evidence; default "
            "Threat/Environmental values (Not Defined)."
        ),
        "metrics": metrics,
        "source": "FIRST CVSS v4.0 reference implementation (BSD-2-Clause)",
        "reference": "https://www.first.org/cvss/v4.0/specification-document",
    }
