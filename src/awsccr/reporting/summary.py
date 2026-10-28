"""Run summaries shared by the web dashboard and the agent CLI."""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

STATUSES = ["VULNERABLE", "ERROR", "MANUAL_REVIEW", "NOT_VULNERABLE", "NOT_APPLICABLE"]
DONUT_RADIUS = 70
DONUT_GAP = 2.0  # px of surface between segments


def donut(counts: Counter[str]) -> list[dict[str, Any]]:
    """SVG stroke segments (status, count, share, dash, offset) for the status donut."""
    total = sum(counts.values())
    circumference = 2 * math.pi * DONUT_RADIUS
    segments: list[dict[str, Any]] = []
    start = 0.0
    shown = [s for s in STATUSES if counts.get(s)]
    for status in shown:
        length = circumference * counts[status] / total if total else 0.0
        gap = DONUT_GAP if len(shown) > 1 else 0.0
        segments.append(
            {
                "status": status,
                "count": counts[status],
                "share": round(100 * counts[status] / total) if total else 0,
                "dash": f"{max(length - gap, 0.5):.2f} {circumference:.2f}",
                "offset": f"{-start:.2f}",
            }
        )
        start += length
    return segments


def by_service(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per service: check counts by status, vulnerable resources; worst first."""
    rows: dict[str, dict[str, Any]] = {}
    for c in checks:
        row = rows.setdefault(
            c["service"], {"service": c["service"], "counts": Counter(), "total": 0, "resources": 0}
        )
        row["counts"][c["status"]] += 1
        row["total"] += 1
        row["resources"] += int(c.get("resources_vulnerable") or 0)
    return sorted(
        rows.values(),
        key=lambda r: (-r["counts"]["VULNERABLE"], -r["counts"]["ERROR"], r["service"].lower()),
    )
