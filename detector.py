"""
detector.py

SQL Injection detection engine for the playground.

This module defines a small, explainable signature-based detector. It is
intentionally simple and conservative so students can read it easily and see
how pattern matching turns into a risk score. Real-world detection engines
are far more complex and may include ML models, context-aware parsing, and
database-specific heuristics.

Provided functions:
- detect_sqli(payload: str) -> dict
- detect_db_error(exception) -> dict
- check_timing(start_time, end_time, threshold=2.0) -> (elapsed, is_slow)

Run this file directly to execute a set of sample test cases demonstrating
how signatures match common injection payloads.
"""

import re
from typing import List, Dict, Any, Tuple

# ---------------------------------------------------------------------------
# Signature definitions
#
# Each signature is a small heuristic: a human-readable name, a compiled
# regular expression to match likely malicious input, a weight (1-5) that
# contributes to a cumulative score, and an attack type for categorization.
#
# The goal here is not perfection but clarity: students should be able to
# inspect the patterns and understand why certain inputs are labeled risky.
# ---------------------------------------------------------------------------

SIGNATURES = [
    {
        "name": "single_quote",
        "pattern": re.compile(r"'", re.IGNORECASE),
        "weight": 1,
        "type": "quote",
    },
    {
        "name": "double_quote",
        "pattern": re.compile(r'"', re.IGNORECASE),
        "weight": 1,
        "type": "quote",
    },
    {
        "name": "sql_comment_double_dash",
        "pattern": re.compile(r"--\s|--$", re.IGNORECASE),
        "weight": 3,
        "type": "comment",
    },
    {
        "name": "sql_comment_hash",
        "pattern": re.compile(r"#", re.IGNORECASE),
        "weight": 2,
        "type": "comment",
    },
    {
        "name": "sql_comment_block",
        "pattern": re.compile(r"/\*.*\*/", re.IGNORECASE | re.DOTALL),
        "weight": 3,
        "type": "comment",
    },
    {
        "name": "boolean_tautology",
        "pattern": re.compile(r"\bOR\b\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?", re.IGNORECASE),
        "weight": 5,
        "type": "tautology",
    },
    {
        "name": "union_select",
        "pattern": re.compile(r"\bUNION\b\s+\bSELECT\b", re.IGNORECASE),
        "weight": 5,
        "type": "union",
    },
    {
        "name": "stacked_queries",
        "pattern": re.compile(r";\s*(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\b", re.IGNORECASE),
        "weight": 5,
        "type": "stacked_query",
    },
    {
        "name": "sql_keywords",
        "pattern": re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|AND|OR|WHERE|LIMIT)\b", re.IGNORECASE),
        "weight": 2,
        "type": "keyword",
    },
]


def _weight_to_risk(weight: int) -> str:
    """Translate cumulative weight to a human-friendly risk level.

    These thresholds are chosen to produce intuitive categories for demo
    payloads. In a production detector you'd calibrate these against
    labelled data.
    """
    if weight <= 0:
        return "LOW"
    if weight <= 3:
        return "MEDIUM"
    if weight <= 8:
        return "HIGH"
    return "CRITICAL"


def detect_sqli(payload: str) -> Dict[str, Any]:
    """Analyze a payload string for SQL injection signatures.

    Returns a dictionary containing:
    - payload: the original string
    - is_sqli: bool (True if any signature matched)
    - risk_level: LOW/MEDIUM/HIGH/CRITICAL based on cumulative weight
    - matched_patterns: list of signature names that matched
    - attack_types: list of unique attack type categories that matched
    - weight: cumulative numeric weight

    NOTE: This function performs purely syntactic checks (regex matches).
    It cannot know the intent behind an input and will produce false
    positives (e.g. a name with an apostrophe) — this is intentional for
    teaching how heuristics work.
    """
    if payload is None:
        payload = ""

    total_weight = 0
    matched: List[str] = []
    attack_types = set()

    # Check each signature and accumulate weights when a match occurs. We use
    # search (not fullmatch) so signatures can appear anywhere in the input.
    for sig in SIGNATURES:
        if sig["pattern"].search(payload):
            matched.append(sig["name"])
            attack_types.add(sig["type"])
            total_weight += sig["weight"]

    is_sqli = total_weight > 0
    risk_level = _weight_to_risk(total_weight)

    return {
        "payload": payload,
        "is_sqli": is_sqli,
        "risk_level": risk_level,
        "matched_patterns": matched,
        "attack_types": list(attack_types),
        "weight": total_weight,
    }


def detect_db_error(exception: Exception) -> Dict[str, Any]:
    """Return a small dict representing a caught database error.

    The web app will catch DB exceptions and call this helper so the
    detection/logging pipeline records the raw error message for teaching.
    """
    return {
        "is_db_error": True,
        "error_message": str(exception),
    }


def check_timing(start_time: float, end_time: float, threshold: float = 2.0) -> Tuple[float, bool]:
    """Measure elapsed seconds between two timestamps and flag slow responses.

    Timing checks are useful for detecting time-based blind SQLi, where an
    attacker tries to cause delays in DB response. This simple helper returns
    the elapsed seconds and whether it exceeded the provided threshold.
    """
    elapsed = end_time - start_time
    return elapsed, elapsed > threshold


if __name__ == "__main__":
    # Quick interactive tests demonstrating the detector's behaviour on a
    # representative set of payloads. Run `python detector.py` to see the
    # results printed to the console.
    test_payloads = [
        "naveen",                     # benign
        "O'Brien",                    # contains quote but should be low-risk
        "' OR '1'='1' --",            # classic tautology + comment
        "admin'--",                   # common auth bypass
        "1; DROP TABLE users;--",     # stacked query + destructive intent
        "1 UNION SELECT username, password FROM users --",  # data extraction
        "normalinput OR 1=1",         # boolean expression without quotes
    ]

    print("Detector demo - testing sample payloads:\n")
    for p in test_payloads:
        result = detect_sqli(p)
        print(f"Payload: {p!r}")
        print(f"  Is SQLi: {result['is_sqli']}")
        print(f"  Weight: {result['weight']}")
        print(f"  Risk: {result['risk_level']}")
        print(f"  Matched: {result['matched_patterns']}")
        print(f"  Types: {result['attack_types']}\n")


