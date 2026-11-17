"""One-click deliverables zip for a run (D-094).

Logs, reports, lists and the raw scan output in one file, named per account and scan
time (local zone). It holds REAL identifiers, like the Excel tracker and the executive
report. It reads the engagement folder only and writes only the zip (and, when they
are missing, the executive report and Excel tracker it would otherwise lack).
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.core import auditlog
from awsccr.reporting.csv_writer import render
from awsccr.reporting.output import slug
from awsccr.reporting.runlabel import stamp, when

ATTACK_CHAIN_COLUMNS = [
    "path_id",
    "path_severity",
    "path_title",
    "step_no",
    "stage",
    "resource_type",
    "resource_name",
    "resource_id",
    "resource_arn",
    "account_id",
    "region",
    "check_id",
    "evidence",
]

RUN_LOGS = ("scan.log", "api_calls.json", "api_calls.csv", "api_calls_summary.csv")
RUN_LISTS = ("summary.csv", "summary.json", "attack_paths.csv", "attack_signals.csv")
SCAN_INDEX_COLUMNS = [
    "check_id",
    "check_title",
    "service",
    "status",
    "folder_in_zip",
    "output_path",
]

# Windows refuses paths over 260 characters when extracting, and Excel will not open a
# file whose full path is over 218. Windows' "Extract All" also makes a folder named
# after the zip, so the zip stem and the top folder both count. These caps keep the
# longest entry within 218 from a typical C:\Users\<name>\Downloads (D-097). Check
# folders in the zip are the check ID alone (D-104).
MAX_CLIENT_IN_NAME = 20


@dataclass
class BundleResult:
    path: Path
    included: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)


def _read_json(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def accounts(run_dir: Path) -> list[str]:
    run = _read_json(run_dir / "summary.json").get("run") or {}
    return sorted(
        {str(a.get("account_id")) for a in run.get("accounts") or [] if a.get("account_id")}
    )


def _who(run_dir: Path) -> str:
    ids = accounts(run_dir)
    return ids[0] if len(ids) == 1 else f"org-{len(ids)}accts" if ids else "no-account"


def bundle_name(eng: eng_mod.Engagement, run_dir: Path) -> str:
    """``<client>_<account|org-Naccts>_<2026-11-03_1625IST>_deliverables.zip``."""
    return f"{_short_client(eng)}_{_who(run_dir)}_{stamp(run_dir.name)}_deliverables.zip"


def _trim(name: str, limit: int) -> str:
    """Cut to ``limit``; Windows drops a trailing dot, so never end on a separator."""
    return name[:limit].rstrip("-._ ")


def _short_client(eng: eng_mod.Engagement) -> str:
    try:
        client = slug(eng.client)
    except ValueError:
        client = slug(eng.root.name)
    return _trim(client, MAX_CLIENT_IN_NAME)


def top_folder(run_dir: Path) -> str:
    """Short but different per account and scan, so extracting several zips into one
    folder cannot overwrite one scan with another."""
    return f"{_who(run_dir)}_{stamp(run_dir.name)}"


def _check_rows(run_dir: Path) -> dict[str, dict[str, Any]]:
    """Summary rows by their on-disk folder (``<service>/<module_name>``)."""
    checks = _read_json(run_dir / "summary.json").get("checks") or []
    return {str(c["output_path"]): c for c in checks if c.get("output_path")}


def short_check_folder(name: str, check_id: str = "") -> str:
    """``ECS-09`` for a check folder inside a zip (D-104).

    Check IDs are unique and never reused, so they cannot collide. A folder with no
    known check ID gets ``x-<hash of its name>`` for the same reason.
    """
    if check_id:
        return check_id
    return "x-" + hashlib.sha256(name.encode()).hexdigest()[:8]


def scan_entry(rel: str, rows: dict[str, dict[str, Any]]) -> str:
    """The zip path under ``scan/`` for a run file. Files on disk keep their full names."""
    parts = rel.split("/")
    if len(parts) < 3:
        return rel
    folder = "/".join(parts[:2])
    check_id = str(rows.get(folder, {}).get("check_id") or "")
    return "/".join([parts[0], short_check_folder(parts[1], check_id), *parts[2:]])


def scan_entries(run_dir: Path) -> dict[Path, str]:
    """Every file in a run mapped to its short path inside a zip."""
    rows = _check_rows(run_dir)
    return {
        p: scan_entry(p.relative_to(run_dir).as_posix(), rows)
        for p in sorted(run_dir.rglob("*"))
        if p.is_file()
    }


def _scan_index_csv(run_dir: Path) -> str:
    rows = _check_rows(run_dir)
    return render(
        [
            {
                **{k: row.get(k, "") for k in SCAN_INDEX_COLUMNS},
                "folder_in_zip": "scan/" + scan_entry(f"{folder}/x", rows).rsplit("/", 1)[0],
            }
            for folder, row in rows.items()
        ],
        SCAN_INDEX_COLUMNS,
    )


def attack_chain_rows(run_dir: Path) -> list[dict[str, Any]] | None:
    """One row per resource at each step of each attack path; ``None`` if not produced."""
    path = run_dir / "attack_paths.json"
    if not path.is_file():
        return None
    rows: list[dict[str, Any]] = []
    for p in _read_json(path).get("resources") or []:
        for i, s in enumerate(p.get("steps") or [], start=1):
            rows.append(
                {
                    "path_id": p.get("id", ""),
                    "path_severity": p.get("severity", ""),
                    "path_title": p.get("title", ""),
                    "step_no": i,
                    **{k: s.get(k, "") for k in ATTACK_CHAIN_COLUMNS[4:]},
                }
            )
    return rows


def _inventory_csv(run_dir: Path) -> str:
    from awsccr.reporting.inventory import CSV_COLUMNS, build_inventory, csv_rows
    from awsccr.reporting.runio import load_run

    return render(csv_rows(build_inventory(load_run(run_dir))["resources"]), CSV_COLUMNS)


def _ensure(label: str, make: Callable[[], Path], missing: list[str]) -> Path | None:
    try:
        return make()
    except Exception as exc:  # a broken report must not block the rest of the bundle
        missing.append(f"{label}: could not be generated ({type(exc).__name__}: {exc})")
        return None


def write_bundle(
    eng: eng_mod.Engagement, run_dir: Path, catalog: Any, target: Path | None = None
) -> BundleResult:
    """Zip one scan's deliverables. AI final report exports are engagement-wide and
    built from the latest scan, so they are only included for the latest scan."""
    from awsccr.reportcli import export_name
    from awsccr.reporting.excel_tracker import default_report_path, write_report
    from awsccr.reporting.html_report import write_report_html
    from awsccr.reporting.runio import load_run

    exports = eng.path("exports")
    exports.mkdir(parents=True, exist_ok=True)
    target = target or exports / bundle_name(eng, run_dir)
    result = BundleResult(path=target)
    root = top_folder(run_dir)
    files: list[tuple[Path, str]] = []
    texts: list[tuple[str, str]] = []

    def add(src: Path, arc: str, label: str) -> None:
        if src.is_file():
            files.append((src, arc))
            result.included.append(arc)
        else:
            result.missing.append(f"{label}: not present for this scan")

    for name in RUN_LOGS:
        add(run_dir / name, f"logs/{name}", name)
    logs = [eng.path("runs") / auditlog.LOG_NAME, auditlog.engagement_log_path(eng.root)]
    found = [p for p in logs if p.is_file()]
    for p in found:
        arc = f"logs/{p.parent.name}_{p.name}" if len(found) > 1 else f"logs/{p.name}"
        files.append((p, arc))
        result.included.append(arc)
    if not found:
        result.missing.append(f"{auditlog.LOG_NAME}: no command log yet")

    html = exports / export_name(run_dir)
    if not html.is_file():
        _ensure(
            "executive report", lambda: write_report_html(load_run(run_dir), html), result.missing
        )
    add(html, f"reports/{html.name}", "executive report")
    xlsx = default_report_path(run_dir, _read_json(run_dir / "summary.json"))
    if not xlsx.is_file():
        _ensure("Excel tracker", lambda: write_report(run_dir, catalog).path, result.missing)
    if xlsx.is_file():
        short = f"AWS_Config_Review_{_short_client(eng)}_{run_dir.name}.xlsx"
        add(xlsx, f"reports/{short}", "Excel tracker")
    if eng.latest_run() == run_dir:
        for p in sorted(exports.glob("findings_*")):
            if p.is_file():
                add(p, f"reports/{p.name}", p.name)
    elif any(exports.glob("findings_*")):
        result.missing.append(
            "AI final report: left out, it was built from the latest scan, not this one"
        )

    texts.append(("lists/inventory.csv", _inventory_csv(run_dir)))
    result.included.append("lists/inventory.csv")
    for name in RUN_LISTS:
        add(run_dir / name, f"lists/{name}", name)
    add(run_dir / "exposure.csv", "lists/internet_exposed_resources.csv", "internet exposure list")
    chain = attack_chain_rows(run_dir)
    if chain is None:
        result.missing.append("attack chain resources: this scan has no attack path data")
    else:
        texts.append(("lists/attack_chain_resources.csv", render(chain, ATTACK_CHAIN_COLUMNS)))
        result.included.append("lists/attack_chain_resources.csv")

    texts.append(("lists/scan_index.csv", _scan_index_csv(run_dir)))
    result.included.append("lists/scan_index.csv")

    skip = {run_dir / n for n in (*RUN_LOGS, *RUN_LISTS)}
    scan = {
        p: arc for p, arc in scan_entries(run_dir).items() if p not in skip and p.suffix != ".xlsx"
    }
    texts.append(("README.txt", _readme(eng, run_dir, result)))

    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
            for arc, text in texts:
                zf.writestr(f"{root}/{arc}", text)
            for src, arc in files:
                zf.write(src, f"{root}/{arc}")
            for p, arc in scan.items():
                zf.write(p, f"{root}/scan/{arc}")
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return result


def _readme(eng: eng_mod.Engagement, run_dir: Path, result: BundleResult) -> str:
    run = _read_json(run_dir / "summary.json").get("run") or {}
    prov = run.get("provenance") or {}
    lines = [
        f"aws-ccr deliverables: {eng.client}",
        "",
        f"Scan:       {when(run_dir.name)}  (folder {run_dir.name})",
        f"Accounts:   {', '.join(accounts(run_dir)) or '-'}",
        f"Regions:    {', '.join(run.get('regions') or []) or '-'}",
        f"Tool:       {prov.get('tool_version', '?')} ({prov.get('git_commit', '?')})",
        "",
        "CONTAINS REAL IDENTIFIERS (account IDs, resource names). Handle as client data.",
        "",
        "logs/     scan.log (what the scan did), api_calls.json / api_calls_summary.csv",
        "          (every AWS call, read-only), command_log.jsonl (actions taken in the tool)",
        "reports/  executive report (HTML), Excel tracker, AI final report exports",
        "lists/    inventory, run summary, internet exposed resources, attack chain",
        "          resources (one row per step of every attack path), attack paths, attack signals",
        "scan/     raw per-check output (all_resources / vulnerable_resources, JSON and CSV)",
        "          Check folders here are named by check ID only (for example scan/ec2/EC2-01)",
        "          so the zip extracts on Windows. lists/scan_index.csv maps each one to its",
        "          check title and to the output_path shown in summary.csv and summary.json.",
        "",
        "Included:",
        *[f"  {x}" for x in result.included],
    ]
    if result.missing:
        lines += ["", "Not included:", *[f"  {x}" for x in result.missing]]
    return "\n".join(lines) + "\n"
