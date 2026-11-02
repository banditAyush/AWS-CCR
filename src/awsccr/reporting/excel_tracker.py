"""Excel tracker report: a copy of the master tracker with Status and Affected Resources.

The master workbook is never opened for writing. It is copied byte for byte
into the run directory, and only the copy is edited. Values go on each
control's first row (``source_row`` in the catalog, D-012).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import zipfile
from copy import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from openpyxl import load_workbook
from openpyxl.cell.cell import Cell, MergedCell
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.worksheet.worksheet import Worksheet

from awsccr.core.catalog import REPO_ROOT, Catalog
from awsccr.reporting.output import slug

MASTER_PATH = REPO_ROOT / "data" / "source" / "AWS_Config_Review_Tracker_Master.xlsx"
SHEET = "Test Cases"
HEADER_ROW = 2
FIRST_DATA_ROW = 3
TEMPLATE_COLUMN = "H"  # Remarks: the new columns copy its styles
STATUS_COLUMN = "I"
RESOURCES_COLUMN = "J"
STATUS_WIDTH = 18.0
RESOURCES_WIDTH = 60.0
CELL_LIMIT = 32767  # Excel's maximum characters per cell
DO_NOT_REPORT = "DO NOT REPORT (catalog report=false)"
SHARED_STRINGS = "xl/sharedStrings.xml"

STATUS_LABELS = {
    "VULNERABLE": "Vulnerable",
    "NOT_VULNERABLE": "Not Vulnerable",
    "NOT_APPLICABLE": "Not Applicable",
    "MANUAL_REVIEW": "Manual Review",
    "ERROR": "Error",
}


@dataclass
class ControlResult:
    check_id: str
    status: str
    report: bool
    affected: list[str]


@dataclass
class ReportResult:
    path: Path
    written: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    dropped_parts: list[str] = field(default_factory=list)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def affected_name(resource: dict[str, Any], qualify_account: bool, qualify_region: bool) -> str:
    """Resource name, qualified by account and/or region when the run spans several."""
    name = str(resource.get("resource_name") or resource.get("resource_id") or "")
    where: list[str] = []
    if qualify_account and resource.get("account_id"):
        where.append(str(resource["account_id"]))
    if qualify_region and resource.get("region"):
        where.append(str(resource["region"]))
    return f"{name} [{'/'.join(where)}]" if where else name


def mute_suffix(resource: dict[str, Any]) -> str:
    """`` (accepted risk until <date>)`` for a muted resource (D-077), else empty."""
    mute = resource.get("mute")
    if isinstance(mute, dict) and mute.get("expires"):
        return f" (accepted risk until {mute['expires']})"
    return ""


def affected_cell(names: list[str], limit: int = CELL_LIMIT) -> str:
    """One name per line; truncated with '+N more, see CSV' to fit one cell."""
    text = "\n".join(names)
    if len(text) <= limit:
        return text
    kept: list[str] = []
    for i, name in enumerate(names):
        suffix = f"+{len(names) - i - 1} more, see CSV"
        candidate = "\n".join([*kept, name, suffix])
        if len(candidate) > limit:
            break
        kept.append(name)
    return "\n".join([*kept, f"+{len(names) - len(kept)} more, see CSV"])


def load_run(run_dir: Path) -> tuple[dict[str, Any], list[ControlResult]]:
    """Read ``summary.json`` and each check's vulnerable resources."""
    summary_path = run_dir / "summary.json"
    if not summary_path.is_file():
        raise FileNotFoundError(f"not a run directory (no summary.json): {run_dir}")
    summary: dict[str, Any] = json.loads(summary_path.read_text(encoding="utf-8"))
    run = summary.get("run", {})
    qualify_account = len(run.get("accounts", [])) > 1
    qualify_region = len(run.get("regions", [])) > 1
    controls: list[ControlResult] = []
    for check in summary.get("checks", []):
        vuln_path = run_dir / check["output_path"] / "vulnerable_resources.json"
        resources = (
            json.loads(vuln_path.read_text(encoding="utf-8")).get("resources", [])
            if vuln_path.is_file()
            else []
        )
        names = list(
            dict.fromkeys(
                affected_name(r, qualify_account, qualify_region) + mute_suffix(r)
                for r in resources
            )
        )
        controls.append(
            ControlResult(
                check_id=check["check_id"],
                status=check["status"],
                report=str(check.get("report", "true")).lower() != "false",
                affected=names,
            )
        )
    return summary, controls


def _copy_style(source: Cell, target: Cell, wrap: bool = False) -> None:
    target.font = copy(source.font)
    target.fill = copy(source.fill)
    target.border = copy(source.border)
    target.number_format = source.number_format
    target.protection = copy(source.protection)
    alignment = copy(source.alignment)
    if wrap:
        alignment.wrap_text = True
        alignment.vertical = "top"
    target.alignment = alignment


def _set_text(cell: Cell, text: str) -> None:
    cell.value = text
    cell.data_type = "s"  # never let a resource name be read as a formula


def add_columns(ws: Worksheet) -> None:
    """Add the Status and Affected Resources columns, styled like Remarks."""
    for col in (STATUS_COLUMN, RESOURCES_COLUMN):
        _copy_style(ws[f"{TEMPLATE_COLUMN}1"], ws[f"{col}1"])
        _copy_style(ws[f"{TEMPLATE_COLUMN}{HEADER_ROW}"], ws[f"{col}{HEADER_ROW}"])
        for row in range(FIRST_DATA_ROW, ws.max_row + 1):
            _copy_style(
                ws[f"{TEMPLATE_COLUMN}{row}"],
                ws[f"{col}{row}"],
                wrap=col == RESOURCES_COLUMN,
            )
    _set_text(ws[f"{STATUS_COLUMN}{HEADER_ROW}"], "Status")
    _set_text(ws[f"{RESOURCES_COLUMN}{HEADER_ROW}"], "Affected Resources")
    ws.column_dimensions[STATUS_COLUMN].width = STATUS_WIDTH
    ws.column_dimensions[RESOURCES_COLUMN].width = RESOURCES_WIDTH
    choices = ",".join(STATUS_LABELS.values())
    dv = DataValidation(type="list", formula1=f'"{choices}"', allow_blank=True)
    dv.add(f"{STATUS_COLUMN}{FIRST_DATA_ROW}:{STATUS_COLUMN}{ws.max_row}")
    ws.add_data_validation(dv)


def fill_controls(
    ws: Worksheet, catalog: Catalog, controls: list[ControlResult], result: ReportResult
) -> None:
    for control in controls:
        entry = catalog.resolve(control.check_id)
        if entry is None or entry.source_row is None:
            result.warnings.append(f"{control.check_id}: not in the catalog with a tracker row")
            continue
        label = STATUS_LABELS.get(control.status)
        if label is None:
            result.warnings.append(f"{control.check_id}: unknown status {control.status!r}")
            continue
        row = entry.source_row
        if ws[f"C{row}"].value in (None, ""):
            result.warnings.append(f"{control.check_id}: tracker row {row} has no test case")
        lines = control.affected if control.report else [DO_NOT_REPORT, *control.affected]
        _set_text(ws[f"{STATUS_COLUMN}{row}"], label)
        _set_text(ws[f"{RESOURCES_COLUMN}{row}"], affected_cell(lines))
        result.written.append(control.check_id)


def default_report_path(run_dir: Path, summary: dict[str, Any]) -> Path:
    client = slug(str(summary.get("run", {}).get("client") or "client"))
    return run_dir / f"AWS_Config_Review_{client}_{run_dir.name}.xlsx"


def zip_parts(path: Path) -> set[str]:
    with zipfile.ZipFile(path) as zf:
        return set(zf.namelist())


def write_report(
    run_dir: Path,
    catalog: Catalog,
    *,
    master: Path = MASTER_PATH,
    out: Path | None = None,
    force: bool = False,
) -> ReportResult:
    summary, controls = load_run(run_dir)
    target = out or default_report_path(run_dir, summary)
    if target.resolve() == master.resolve():
        raise ValueError("refusing to write the report over the master tracker")
    if target.exists() and not force:
        raise FileExistsError(f"report already exists (use --force): {target}")
    master_hash = sha256(master)
    result = ReportResult(path=target)

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".xlsx", dir=target.parent)
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        shutil.copyfile(master, tmp)
        wb = load_workbook(tmp)
        if SHEET not in wb.sheetnames:
            raise ValueError(f"master tracker has no {SHEET!r} sheet")
        ws = wb[SHEET]
        add_columns(ws)
        fill_controls(ws, catalog, controls, result)
        wb.save(tmp)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    if sha256(master) != master_hash:  # pragma: no cover - defensive
        raise RuntimeError("master tracker changed while writing the report")
    # openpyxl stores strings inline, so the shared-strings part is replaced, not lost.
    result.dropped_parts = sorted(zip_parts(master) - zip_parts(target) - {SHARED_STRINGS})
    result.warnings.extend(verify_preserved(master, target))
    return result


def _style_key(cell: Cell | MergedCell) -> tuple[Any, ...]:
    return (
        repr(cell.font),
        repr(cell.fill),
        repr(cell.border),
        repr(cell.alignment),
        cell.number_format,
    )


def verify_preserved(master: Path, report: Path) -> list[str]:
    """Differences between the master and the report outside the two new columns."""
    a = load_workbook(master)
    b = load_workbook(report)
    problems: list[str] = []
    if a.sheetnames != b.sheetnames:
        return [f"sheet names differ: {a.sheetnames} vs {b.sheetnames}"]
    for name in a.sheetnames:
        wa, wb_ = a[name], b[name]
        skip = {STATUS_COLUMN, RESOURCES_COLUMN} if name == SHEET else set()
        for row in wa.iter_rows():
            for ca in row:
                if get_column_letter(ca.column) in skip:
                    continue
                cb = wb_[ca.coordinate]
                if ca.value != cb.value:
                    problems.append(f"{name}!{ca.coordinate}: value changed")
                elif _style_key(ca) != _style_key(cb):
                    problems.append(f"{name}!{ca.coordinate}: style changed")
        if {str(r) for r in wa.merged_cells.ranges} != {str(r) for r in wb_.merged_cells.ranges}:
            problems.append(f"{name}: merged cells differ")
        for col, dim in wa.column_dimensions.items():
            if col not in skip and dim.width != wb_.column_dimensions[col].width:
                problems.append(f"{name}: column {col} width changed")
        for idx, dim in wa.row_dimensions.items():
            if dim.height != wb_.row_dimensions[idx].height:
                problems.append(f"{name}: row {idx} height changed")
        old_dv = {(str(d.sqref), d.formula1) for d in wa.data_validations.dataValidation}
        new_dv = {(str(d.sqref), d.formula1) for d in wb_.data_validations.dataValidation}
        if not old_dv <= new_dv:
            problems.append(f"{name}: data validation lost")
        old_cf = {str(c.sqref) for c in wa.conditional_formatting}
        if not old_cf <= {str(c.sqref) for c in wb_.conditional_formatting}:
            problems.append(f"{name}: conditional formatting lost")
        if wa.freeze_panes != wb_.freeze_panes:
            problems.append(f"{name}: freeze panes changed")
    return problems
