"""
tester.py

Automated testing script for the SQLi Playground.

IMPORTANT:
- Run this script while the Flask app (app.py) is running in a separate
  terminal at http://127.0.0.1:5000.
- Requires the `requests` library: pip install requests

This script POSTs payloads to the login endpoints and reports whether the
vulnerable route allowed a bypass while the safe route should block it.
"""

import requests
import time
from typing import List, Dict, Tuple, Any
import textwrap

BASE = "http://127.0.0.1:5000"

# Define the test cases required by the user. Each entry includes the payload,
# a short human-friendly attack type description, and a flag `is_malicious`
# indicating whether this is an attack payload (True) or a benign control (False).
TEST_CASES: List[Dict[str, Any]] = [
    {"payload": "' OR '1'='1", "type": "Boolean Tautology Bypass", "is_malicious": True},
    {"payload": "admin' --", "type": "Comment Injection Bypass", "is_malicious": True},
    {"payload": "' OR 1=1--", "type": "Boolean Tautology Variant", "is_malicious": True},
    {"payload": "' UNION SELECT 1,2,3,4--", "type": "UNION Column Probe", "is_malicious": True},
    {"payload": "nonexistent' UNION SELECT id, username, password, 1 FROM users--", "type": "UNION Data Extraction", "is_malicious": True},
    {"payload": "naveen", "type": "Legitimate Input - Control", "is_malicious": False},
    {"payload": "O'Brien", "type": "Legitimate Input With Apostrophe - Control", "is_malicious": False},
    {"payload": "'; DROP TABLE users--", "type": "Stacked Query Attempt", "is_malicious": True},
]


def test_endpoint(endpoint: str, payload: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Test a login endpoint by POSTing username=payload and a fixed password.

    Returns a dict containing payload, elapsed_time (seconds), success (bool),
    status_code (int or None), and error (None or string).
    """
    url = BASE + endpoint
    data = {"username": payload, "password": "test123"}
    start = time.time()
    try:
        resp = requests.post(url, data=data, timeout=timeout)
        elapsed = time.time() - start
        text = resp.text or ""
        success = "Welcome" in text
        return {
            "payload": payload,
            "elapsed": round(elapsed, 3),
            "success": bool(success),
            "status_code": resp.status_code,
            "error": None,
        }
    except requests.RequestException as e:
        elapsed = time.time() - start
        return {
            "payload": payload,
            "elapsed": round(elapsed, 3),
            "success": False,
            "status_code": None,
            "error": str(e),
        }


def truncate(s: str, length: int) -> str:
    """Truncate long payloads for table display, preserving start and end."""
    if len(s) <= length:
        return s
    return s[: length - 3] + "..."


def main():
    # Headers for output table
    col_payload = 40
    col_type = 32
    col_vuln = 12
    col_safe = 12
    col_time = 8

    results: List[Tuple[str, str, str, str, float]] = []
    vuln_bypassed = 0
    safe_bypassed = 0
    total_elapsed = 0.0
    total_requests = 0

    print("Ensure the Flask app is running at http://127.0.0.1:5000 in a separate terminal.")
    print("Running tests against /login (vulnerable) and /login-safe (safe)\n")

    for case in TEST_CASES:
        payload = case["payload"]
        attack_type = case["type"]

        # Test vulnerable route
        res_v = test_endpoint("/login", payload)
        time.sleep(0.3)  # small delay between requests to avoid flooding
        # Test safe route
        res_s = test_endpoint("/login-safe", payload)
        time.sleep(0.3)

        # Compute results strings
        vuln_result = "BYPASSED" if res_v["success"] else ("ERROR" if res_v["error"] else "BLOCKED")
        safe_result = "BYPASSED" if res_s["success"] else ("ERROR" if res_s["error"] else "BLOCKED")

        # Accumulate stats
        if res_v["success"]:
            vuln_bypassed += 1
        if res_s["success"]:
            safe_bypassed += 1

        total_elapsed += (res_v["elapsed"] or 0) + (res_s["elapsed"] or 0)
        total_requests += 2

        results.append((payload, attack_type, vuln_result, safe_result, res_v["elapsed"], res_s["elapsed"]))

    # Print table header. Use str.format with named width parameters to avoid
    # confusing nested f-string formatting when literals are used.
    header = "{:<{p}}  {:<{t}}  {:<{v}}  {:<{s}}  {:>{tv}}  {:>{ts}}".format(
        "Payload", "Attack Type", "Vulnerable", "Safe", "T.V", "T.S",
        p=col_payload, t=col_type, v=col_vuln, s=col_safe, tv=col_time, ts=col_time,
    )
    sep = "-" * len(header)
    print(sep)
    print(header)
    print(sep)

    # Print rows
    for row in results:
        payload_display = truncate(row[0], col_payload)
        attack_display = truncate(row[1], col_type)
        vuln_display = row[2]
        safe_display = row[3]
        t_v = f"{row[4]:.3f}" if isinstance(row[4], (float, int)) else "-"
        t_s = f"{row[5]:.3f}" if isinstance(row[5], (float, int)) else "-"
        print(f"{payload_display:{col_payload}}  {attack_display:{col_type}}  {vuln_display:{col_vuln}}  {safe_display:{col_safe}}  {t_v:>{col_time}}  {t_s:>{col_time}}")

    print(sep)

    # Summary
    avg_resp = (total_elapsed / total_requests) if total_requests else 0.0
    print(f"Total payloads tested: {len(TEST_CASES)}")
    print(f"Bypassed vulnerable route: {vuln_bypassed}")
    print(f"Bypassed safe route: {safe_bypassed}")
    print(f"Average response time (per request): {avg_resp:.3f}s")


if __name__ == "__main__":
    main()


