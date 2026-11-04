"""Writes a run to ``output/<client>/<timestamp>/``."""

from __future__ import annotations

import dataclasses
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from awsccr.core.runner import CheckOutcome, RunResult
from awsccr.reporting.csv_writer import render, write_resources_csv
from awsccr.reporting.files import write_atomic
from awsccr.reporting.json_writer import check_document, check_metadata, write_json

SUMMARY_COLUMNS = [
    "check_id",
    "check_title",
    "service",
    "status",
    "severity",
    "report",
    "automation",
    "resources_evaluated",
    "resources_vulnerable",
    "errors",
    "status_reason",
    "output_path",
]


def slug(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", text.strip()).strip("-.")
    if not cleaned:
        raise ValueError(f"invalid client name {text!r}")
    return cleaned


def run_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


def check_dir(run_dir: Path, outcome: CheckOutcome) -> Path:
    return run_dir / outcome.entry.service_slug / outcome.entry.module_name


def write_check(run_dir: Path, run: RunResult, outcome: CheckOutcome) -> Path:
    folder = check_dir(run_dir, outcome)
    everything = outcome.resources
    vulnerable = outcome.vulnerable_resources
    write_json(folder / "all_resources.json", check_document(outcome, run.info, everything))
    write_json(folder / "vulnerable_resources.json", check_document(outcome, run.info, vulnerable))
    write_resources_csv(folder / "all_resources.csv", outcome, everything)
    write_resources_csv(folder / "vulnerable_resources.csv", outcome, vulnerable)
    return folder


def summary_row(run_dir: Path, outcome: CheckOutcome) -> dict[str, Any]:
    return {
        "check_id": outcome.entry.check_id,
        "check_title": outcome.entry.title,
        "service": outcome.entry.service,
        "status": outcome.status.value,
        "severity": outcome.rating.severity,
        "report": "true" if outcome.entry.report else "false",
        "automation": outcome.entry.automation,
        "resources_evaluated": len(outcome.resources),
        "resources_vulnerable": len(outcome.vulnerable_resources),
        "errors": len(outcome.errors),
        "status_reason": outcome.reason,
        "output_path": check_dir(run_dir, outcome).relative_to(run_dir).as_posix(),
    }


ARTIFACT_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
RESERVED_ARTIFACTS = {"summary", "operations", "api_calls", "api_calls_summary"}
IDENTITY_COLUMNS = [
    "resource_type",
    "resource_name",
    "resource_id",
    "resource_arn",
    "account_id",
    "region",
]


def artifact_columns(resources: list[dict[str, Any]]) -> list[str]:
    """Identity columns first, then every other flat (non-nested) key, sorted."""
    flat = {
        k
        for r in resources
        for k, v in r.items()
        if not isinstance(v, dict | list) and k not in IDENTITY_COLUMNS
    }
    return [c for c in IDENTITY_COLUMNS if any(c in r for r in resources)] + sorted(flat)


def write_artifact(run_dir: Path, name: str, document: dict[str, Any]) -> None:
    """Write a post-process artifact as ``<name>.json`` (+ ``<name>.csv``)."""
    if not ARTIFACT_NAME.match(name) or name in RESERVED_ARTIFACTS:
        raise ValueError(f"invalid artifact name {name!r}")
    write_json(run_dir / f"{name}.json", document)
    resources = document.get("resources")
    if isinstance(resources, list) and all(isinstance(r, dict) for r in resources):
        write_atomic(run_dir / f"{name}.csv", render(resources, artifact_columns(resources)))


def write_run(run: RunResult, output_dir: Path, timestamp: str | None = None) -> Path:
    run_dir = output_dir / slug(run.info.client) / (timestamp or run_timestamp())
    if run_dir.exists() and any(run_dir.iterdir()):
        raise FileExistsError(f"run directory already exists: {run_dir}")
    for outcome in run.outcomes:
        write_check(run_dir, run, outcome)
    rows = [summary_row(run_dir, o) for o in run.outcomes]
    counts: dict[str, int] = {}
    for o in run.outcomes:
        counts[o.status.value] = counts.get(o.status.value, 0) + 1
    summary = {
        "run": {
            "client": run.info.client,
            "accounts": run.info.accounts,
            "regions": run.info.regions,
            "global_home_region": run.info.global_home_region,
            "started_at": run.info.started_at,
            "ended_at": run.info.ended_at,
            "disabled_checks": run.info.disabled_checks,
            "provenance": run.info.provenance,
        },
        "status_counts": dict(sorted(counts.items())),
        "checks": [
            {
                **summary_row(run_dir, o),
                **run.check_extras.get(o.entry.check_id, {}),
                "check": check_metadata(o),
            }
            for o in run.outcomes
        ],
        **run.summary_extras,
    }
    write_json(run_dir / "summary.json", summary)
    for name, document in sorted(run.artifacts.items()):
        write_artifact(run_dir, name, document)
    # Every AWS operation the run invoked; `awsccr gen-policy --run` can merge these.
    write_json(
        run_dir / "operations.json",
        {"operations": [dataclasses.asdict(op) for op in run.operations]},
    )
    write_atomic(run_dir / "summary.csv", render(rows, SUMMARY_COLUMNS))
    write_api_calls(run_dir, run.api_calls)
    return run_dir


API_CALL_SUMMARY_COLUMNS = [
    "account_id", "region", "service", "operation", "calls", "pages", "errors", "outcomes",
]  # fmt: skip


def write_api_calls(run_dir: Path, calls: list[dict[str, Any]]) -> None:
    """``api_calls.json`` and ``api_calls.csv`` (one entry per HTTP request, exact
    parameters, D-095) and ``api_calls_summary.csv`` (per operation, D-084)."""
    from awsccr.reporting import calllog

    calls = calllog.enrich(calls)
    write_json(run_dir / "api_calls.json", {"calls": calls})
    write_atomic(run_dir / "api_calls.csv", render(calllog.csv_rows(calls), calllog.CSV_COLUMNS))
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for c in calls:
        key = (c["account_id"], c["region"], c["service"], c["operation"])
        g = groups.setdefault(
            key,
            dict(zip(API_CALL_SUMMARY_COLUMNS[:4], key, strict=True))
            | {"calls": 0, "pages": 0, "errors": 0, "outcomes": set()},
        )
        g["calls"] += 1
        g["pages"] += c["pages"]
        g["errors"] += c["outcome"] not in ("ok", "retried")
        g["outcomes"].add(c["outcome"])
    rows = [{**g, "outcomes": ";".join(sorted(g["outcomes"]))} for _, g in sorted(groups.items())]
    write_atomic(run_dir / "api_calls_summary.csv", render(rows, API_CALL_SUMMARY_COLUMNS))
