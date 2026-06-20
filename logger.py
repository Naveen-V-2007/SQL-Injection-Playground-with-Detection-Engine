"""
logger.py

Simple logging layer that records detection attempts into `logs.db` and
provides helper functions used by the dashboard to display recent events and
statistics.

This module intentionally keeps logs lightweight: matched patterns and
attack types are stored as comma-separated strings for easy display. In a
real system you'd use JSON or a structured column type.
"""

import sqlite3
import os
from datetime import datetime, timezone
from typing import List, Dict, Any

# Path to the logs DB located in the same folder as this module
DB_PATH = os.path.join(os.path.dirname(__file__), "logs.db")


def _get_conn():
    return sqlite3.connect(DB_PATH)


def log_attempt(ip: str, route: str, payload: str, detection_result: Dict[str, Any], was_blocked: bool):
    """Insert a detection attempt into the logs database.

    We store timestamp, IP, route, payload, whether it was flagged as SQLi,
    the risk level, matched patterns, attack types, and whether the app
    blocked the attempt (useful to compare vulnerable/safe behavior).
    """
    conn = _get_conn()
    c = conn.cursor()

    # Use a timezone-aware UTC timestamp for clarity in logs
    timestamp = datetime.now(timezone.utc).isoformat()
    is_sqli = 1 if detection_result.get("is_sqli") else 0
    risk_level = detection_result.get("risk_level") or "LOW"
    matched = ",".join(detection_result.get("matched_patterns", []))
    types = ",".join(detection_result.get("attack_types", []))
    was_blocked_int = 1 if was_blocked else 0

    c.execute(
        """
        INSERT INTO attempts (timestamp, ip, route, payload, is_sqli, risk_level, matched_patterns, attack_types, was_blocked)
        VALUES (?,?,?,?,?,?,?,?,?)
        """,
        (timestamp, ip, route, payload, is_sqli, risk_level, matched, types, was_blocked_int),
    )
    conn.commit()
    conn.close()


def get_recent_logs(limit: int = 50) -> List[Dict[str, Any]]:
    """Fetch the most recent log entries for the dashboard."""
    conn = _get_conn()
    c = conn.cursor()
    c.execute("SELECT id, timestamp, ip, route, payload, is_sqli, risk_level, matched_patterns, attack_types, was_blocked FROM attempts ORDER BY id DESC LIMIT ?", (limit,))
    rows = c.fetchall()
    conn.close()

    results = []
    for r in rows:
        results.append({
            "id": r[0],
            "timestamp": r[1],
            "ip": r[2],
            "route": r[3],
            "payload": r[4],
            "is_sqli": bool(r[5]),
            "risk_level": r[6],
            "matched_patterns": r[7],
            "attack_types": r[8],
            "was_blocked": bool(r[9]),
        })
    return results


def get_log_stats() -> Dict[str, Any]:
    """Return summary statistics: total attempts, total flagged SQLi, breakdown by risk level."""
    conn = _get_conn()
    c = conn.cursor()

    c.execute("SELECT COUNT(*) FROM attempts")
    total = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM attempts WHERE is_sqli=1")
    total_flagged = c.fetchone()[0]

    # Breakdown by risk level
    c.execute("SELECT risk_level, COUNT(*) FROM attempts GROUP BY risk_level")
    breakdown = {row[0]: row[1] for row in c.fetchall()}

    conn.close()
    return {
        "total_attempts": total,
        "total_flagged": total_flagged,
        "breakdown": breakdown,
    }


