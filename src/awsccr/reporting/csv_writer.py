"""CSV output: flat, fixed columns. Nested fields stay in JSON only."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from awsccr.core.models import Resource
from awsccr.core.runner import CheckOutcome
from awsccr.reporting.files import write_atomic
from awsccr.reporting.json_writer import resource_sort_key

COLUMNS = [
    "check_id",
    "check_title",
    "service",
    "resource_type",
    "resource_name",
    "resource_id",
    "resource_arn",
    "account_id",
    "region",
    "status",
    "severity",
    "reason",
]
GLOBAL_REGION_LABEL = "global"
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value: Any) -> str:
    """Stringify and neutralise spreadsheet formula injection (D-020)."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\n", " ")
    if text.startswith(FORMULA_PREFIXES):
        text = "'" + text
    return text


def resource_row(outcome: CheckOutcome, r: Resource) -> dict[str, str]:
    e = outcome.entry
    return {
        "check_id": e.check_id,
        "check_title": e.title,
        "service": e.service,
        "resource_type": r.resource_type,
        "resource_name": r.name,
        "resource_id": r.id,
        "resource_arn": r.arn,
        "account_id": r.account_id,
        "region": r.region or GLOBAL_REGION_LABEL,
        "status": "NOT_VULNERABLE" if r.compliant else "VULNERABLE",
        "severity": r.severity or outcome.rating.severity,
        "reason": r.reason,
    }


def render(rows: list[dict[str, Any]], columns: list[str]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({c: safe_cell(row.get(c)) for c in columns})
    return buf.getvalue()


def write_resources_csv(path: Path, outcome: CheckOutcome, resources: list[Resource]) -> None:
    rows = [resource_row(outcome, r) for r in sorted(resources, key=resource_sort_key)]
    write_atomic(path, render(rows, COLUMNS))
