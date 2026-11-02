"""Retest diff: compare two finished runs (raw or masked) resource by resource (D-075).

Classes, per (check, resource):

- ``NEW``: vulnerable in head, absent from base.
- ``REGRESSED``: compliant in base, vulnerable in head.
- ``STILL_OPEN``: vulnerable in both.
- ``FIXED``: vulnerable in base, present and compliant in head, and head re-evaluated it
  reliably (see below).
- ``GONE``: vulnerable in base, absent from a reliable head evaluation (deleted or
  renamed). Never counted as fixed.
- ``NOT_RETESTED``: vulnerable in base, but head cannot vouch for it. Never counted as fixed.

Head is *unreliable* for a resource when the head check is missing, disabled, ERROR, or
an automated check that ended in MANUAL_REVIEW; when the head check recorded an error for
the resource's account and region (a VULNERABLE status hides errors); or when no head
task covered the resource's account and region. A positive head result (vulnerable) is
always trusted; a negative one (compliant or absent) is trusted only when head is
reliable.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from awsccr.reporting.csv_writer import GLOBAL_REGION_LABEL, render
from awsccr.reporting.files import write_atomic
from awsccr.reporting.runio import LoadedCheck, LoadedRun

NEW = "NEW"
REGRESSED = "REGRESSED"
STILL_OPEN = "STILL_OPEN"
NOT_RETESTED = "NOT_RETESTED"
GONE = "GONE"
FIXED = "FIXED"
CLASSES = [NEW, REGRESSED, STILL_OPEN, NOT_RETESTED, GONE, FIXED]
CLASS_HELP = {
    NEW: "vulnerable in head, not seen in base",
    REGRESSED: "compliant in base, vulnerable in head",
    STILL_OPEN: "vulnerable in both runs",
    NOT_RETESTED: "vulnerable in base; head could not re-evaluate it (not counted as fixed)",
    GONE: "vulnerable in base; absent from head (deleted or renamed; not counted as fixed)",
    FIXED: "vulnerable in base; present and compliant in head",
}

# Why head could not vouch for a resource (NOT_RETESTED ``gap``).
GAP_CHECK_MISSING = "check_missing_in_head"
GAP_CHECK_DISABLED = "check_disabled_in_head"
GAP_CHECK_ERROR = "check_error_in_head"
GAP_MANUAL = "check_manual_review_in_head"
GAP_TASK_ERROR = "task_error_in_head"
GAP_SCOPE = "outside_head_scope"

DIFF_CSV_COLUMNS = [
    "check_id",
    "check_title",
    "class",
    "resource_type",
    "resource_name",
    "resource_id",
    "resource_arn",
    "account_id",
    "region",
    "severity",
    "base_reason",
    "head_reason",
]

ResourceKey = tuple[str, ...]


def resource_key(res: dict[str, Any]) -> ResourceKey:
    """ARN when present, else (account, region, type, id). Callers qualify by check ID."""
    arn = str(res.get("resource_arn") or "")
    if arn:
        return ("arn", arn)
    return (
        "id",
        str(res.get("account_id") or ""),
        str(res.get("region") or ""),
        str(res.get("resource_type") or ""),
        str(res.get("resource_id") or ""),
    )


@dataclass
class ResourceDiff:
    check_id: str
    check_title: str
    cls: str
    identity: dict[str, Any]
    severity: str
    base: dict[str, Any] | None
    head: dict[str, Any] | None
    gap: str = ""

    @property
    def muted(self) -> bool:
        side = self.head if self.cls in (NEW, REGRESSED, STILL_OPEN) else self.base
        return bool(side and side.get("mute"))

    def as_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "check_title": self.check_title,
            "class": self.cls,
            **self.identity,
            "severity": self.severity,
            "muted": self.muted,
            "gap": self.gap,
            "base": self.base,
            "head": self.head,
        }

    def csv_row(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "check_title": self.check_title,
            "class": self.cls,
            **self.identity,
            "region": self.identity.get("region") or GLOBAL_REGION_LABEL,
            "severity": self.severity,
            "base_reason": (self.base or {}).get("reason", ""),
            "head_reason": (self.head or {}).get("reason", ""),
        }


@dataclass
class CheckDiff:
    check_id: str
    check_title: str
    service: str
    base_status: str
    head_status: str
    base_severity: str
    head_severity: str
    counts: Counter[str] = field(default_factory=Counter)
    gap: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "check_title": self.check_title,
            "service": self.service,
            "base_status": self.base_status,
            "head_status": self.head_status,
            "base_severity": self.base_severity,
            "head_severity": self.head_severity,
            "head_gap": self.gap,
            "counts": {c: self.counts.get(c, 0) for c in CLASSES},
        }


@dataclass
class RunDiff:
    base: dict[str, Any]
    head: dict[str, Any]
    warnings: list[str]
    checks: list[CheckDiff]
    resources: list[ResourceDiff]

    @property
    def totals(self) -> dict[str, int]:
        counts = Counter(r.cls for r in self.resources)
        return {c: counts.get(c, 0) for c in CLASSES}

    @property
    def muted_totals(self) -> dict[str, int]:
        counts = Counter(r.cls for r in self.resources if r.muted)
        return {c: counts.get(c, 0) for c in CLASSES}

    def by_class(self, cls: str) -> list[ResourceDiff]:
        return [r for r in self.resources if r.cls == cls]

    def as_dict(self) -> dict[str, Any]:
        return {
            "base": self.base,
            "head": self.head,
            "warnings": self.warnings,
            "totals": self.totals,
            "muted_totals": self.muted_totals,
            "classes": CLASS_HELP,
            "checks": [c.as_dict() for c in self.checks],
            "resources": [r.as_dict() for r in self.resources],
        }


# --------------------------------------------------------------------- helpers


def _account_ids(run: LoadedRun) -> set[str]:
    return {str(a.get("account_id") or "") for a in run.info.get("accounts", []) or []} - {""}


def _account_label(account: dict[str, Any]) -> str:
    return str(account.get("account_id") or account.get("name") or "")


def _run_meta(run: LoadedRun) -> dict[str, Any]:
    info = run.info
    return {
        "name": run.name,
        "path": str(run.run_dir),
        "client": info.get("client", ""),
        "started_at": info.get("started_at", ""),
        "accounts": sorted(_account_label(a) for a in info.get("accounts", []) or []),
        "regions": sorted(info.get("regions", []) or []),
        "disabled_checks": sorted(info.get("disabled_checks", []) or []),
        "checks": len(run.checks),
    }


def _diff_list(label: str, base: set[str], head: set[str]) -> list[str]:
    out = []
    if base - head:
        out.append(f"{label} only in base: {', '.join(sorted(base - head))}")
    if head - base:
        out.append(f"{label} only in head: {', '.join(sorted(head - base))}")
    return out


def scope_warnings(base: LoadedRun, head: LoadedRun) -> list[str]:
    b, h = _run_meta(base), _run_meta(head)
    warnings: list[str] = []
    if b["client"] != h["client"]:
        warnings.append(f"client differs: base {b['client']!r}, head {h['client']!r}")
    if b["started_at"] and h["started_at"] and h["started_at"] < b["started_at"]:
        warnings.append("head run started before base run: are --base and --head swapped?")
    warnings += _diff_list("accounts", set(b["accounts"]), set(h["accounts"]))
    warnings += _diff_list("regions", set(b["regions"]), set(h["regions"]))
    warnings += _diff_list("disabled checks", set(b["disabled_checks"]), set(h["disabled_checks"]))
    warnings += _diff_list("checks", set(base.checks), set(head.checks))
    return warnings


def _index(check: LoadedCheck | None) -> dict[ResourceKey, dict[str, Any]]:
    """Resources by key; duplicates merge, vulnerable wins (flag more)."""
    out: dict[ResourceKey, dict[str, Any]] = {}
    for res in check.resources() if check else []:
        key = resource_key(res)
        if key not in out or (out[key].get("compliant", True) and not res.get("compliant", True)):
            out[key] = res
    return out


def _vulnerable(res: dict[str, Any] | None) -> bool:
    return res is not None and not res.get("compliant", True)


def _check_meta(check: LoadedCheck | None) -> dict[str, Any]:
    if check is None:
        return {}
    meta = check.row.get("check")
    return meta if isinstance(meta, dict) else {}


def _automation(check: LoadedCheck) -> str:
    return str(check.row.get("automation") or _check_meta(check).get("automation") or "automated")


def _check_gap(check_id: str, head: LoadedRun) -> str:
    """Why the whole head check cannot vouch for absence/compliance ('' = it can)."""
    check = head.checks.get(check_id)
    if check_id in set(head.info.get("disabled_checks", []) or []):
        return GAP_CHECK_DISABLED
    if check is None:
        return GAP_CHECK_MISSING
    if check.status == "ERROR":
        return GAP_CHECK_ERROR
    if check.status == "MANUAL_REVIEW" and _automation(check) == "automated":
        return GAP_MANUAL
    return ""


def _region_match(a: Any, b: Any) -> bool:
    """A task or error with no region (global) covers every region of its account."""
    return not a or a == b


class _HeadCoverage:
    """Per-resource reliability of one head check: task coverage and task errors."""

    def __init__(self, run: LoadedRun, check: LoadedCheck | None) -> None:
        doc = check.document() if check else {}
        self.errors = [e for e in doc.get("errors", []) or [] if isinstance(e, dict)]
        self.tasks: list[dict[str, Any]] | None = doc.get("tasks")
        self.accounts = _account_ids(run)
        regions: dict[str, set[str]] = {}
        for a in run.info.get("accounts", []) or []:
            acct = str(a.get("account_id") or "")
            if acct:
                regions[acct] = set(a.get("regions") or run.info.get("regions") or [])
        self.account_regions = regions

    def gap(self, res: dict[str, Any]) -> str:
        acct, region = str(res.get("account_id") or ""), res.get("region") or None
        for err in self.errors:
            if (not err.get("account_id") or err["account_id"] == acct) and _region_match(
                err.get("region"), region
            ):
                return GAP_TASK_ERROR
        if self.tasks is not None:  # the tasks the head check actually ran
            covered = any(
                t.get("account_id") == acct and _region_match(t.get("region"), region)
                for t in self.tasks
                if isinstance(t, dict)
            )
            if not covered:
                return GAP_SCOPE
            return ""
        if acct not in self.accounts:  # no task list: fall back to the run's scope
            return GAP_SCOPE
        if region and region not in self.account_regions.get(acct, set()):
            return GAP_SCOPE
        return ""


def _identity(res: dict[str, Any]) -> dict[str, Any]:
    return {
        "resource_type": res.get("resource_type", ""),
        "resource_name": res.get("resource_name", ""),
        "resource_id": res.get("resource_id", ""),
        "resource_arn": res.get("resource_arn", ""),
        "account_id": res.get("account_id", ""),
        "region": res.get("region"),
    }


def _side(res: dict[str, Any] | None) -> dict[str, Any] | None:
    if res is None:
        return None
    out = {"compliant": bool(res.get("compliant", True)), "reason": res.get("reason", "")}
    for key in ("severity", "severity_source", "mute"):
        if res.get(key) is not None:
            out[key] = res[key]
    if res.get("details"):
        out["details"] = res["details"]
    return out


def _severity(res: dict[str, Any] | None, check: LoadedCheck | None) -> str:
    if res is not None and res.get("severity"):
        return str(res["severity"])
    return str(check.row.get("severity") or "") if check else ""


def _title(check_id: str, base: LoadedCheck | None, head: LoadedCheck | None) -> str:
    for c in (head, base):
        if c is not None:
            title = c.row.get("check_title") or _check_meta(c).get("title")
            if title:
                return str(title)
    return check_id


def _classify(
    b: dict[str, Any] | None, h: dict[str, Any] | None, gap: str
) -> tuple[str | None, str]:
    """(class or None when nothing to report, gap kept for NOT_RETESTED)."""
    if _vulnerable(h):
        if _vulnerable(b):
            return STILL_OPEN, ""
        return (REGRESSED if b is not None else NEW), ""
    if not _vulnerable(b):
        return None, ""
    if gap:
        return NOT_RETESTED, gap
    return (FIXED if h is not None else GONE), ""


# --------------------------------------------------------------------- diff


def diff_runs(base: LoadedRun, head: LoadedRun) -> RunDiff:
    checks: list[CheckDiff] = []
    resources: list[ResourceDiff] = []
    for check_id in sorted(set(base.checks) | set(head.checks)):
        bc, hc = base.checks.get(check_id), head.checks.get(check_id)
        title = _title(check_id, bc, hc)
        check_gap = _check_gap(check_id, head)
        coverage = _HeadCoverage(head, hc)
        b_idx, h_idx = _index(bc), _index(hc)
        either = hc or bc
        summary = CheckDiff(
            check_id=check_id,
            check_title=title,
            service=str(either.row.get("service", "")) if either else "",
            base_status=bc.status if bc else "",
            head_status=hc.status if hc else "",
            base_severity=str(bc.row.get("severity") or "") if bc else "",
            head_severity=str(hc.row.get("severity") or "") if hc else "",
            gap=check_gap,
        )
        for key in sorted(set(b_idx) | set(h_idx)):
            b, h = b_idx.get(key), h_idx.get(key)
            if not _vulnerable(b) and not _vulnerable(h):
                continue
            gap = check_gap or coverage.gap(b if b is not None else h or {})
            cls, why = _classify(b, h, gap)
            if cls is None:
                continue
            on_head = cls in (NEW, REGRESSED, STILL_OPEN)
            shown = h if on_head and h is not None else b
            assert shown is not None
            resources.append(
                ResourceDiff(
                    check_id=check_id,
                    check_title=title,
                    cls=cls,
                    identity=_identity(shown),
                    severity=_severity(h, hc) if on_head else _severity(b, bc),
                    base=_side(b),
                    head=_side(h),
                    gap=why,
                )
            )
            summary.counts[cls] += 1
        checks.append(summary)
    return RunDiff(
        base=_run_meta(base),
        head=_run_meta(head),
        warnings=scope_warnings(base, head),
        checks=checks,
        resources=resources,
    )


# --------------------------------------------------------------------- writers


def _md(text: Any) -> str:
    """Neutralise Markdown/HTML control characters in client-derived text."""
    s = "" if text is None else str(text)
    s = s.replace("\r", " ").replace("\n", " ")
    for ch in ("\\", "|", "`", "*", "_", "[", "]", "<", ">", "#"):
        s = s.replace(ch, "\\" + ch)
    return s


def render_markdown(diff: RunDiff) -> str:
    b, h = diff.base, diff.head
    lines = [
        "# Retest report",
        "",
        f"- Base run: {_md(b['name'])} (started {_md(b['started_at']) or 'unknown'})",
        f"- Head run: {_md(h['name'])} (started {_md(h['started_at']) or 'unknown'})",
        "",
        "## Scope warnings",
        "",
    ]
    if diff.warnings:
        lines += [f"- {_md(w)}" for w in diff.warnings]
    else:
        lines.append("None: both runs cover the same accounts, regions and checks.")
    lines += [
        "",
        "## Summary",
        "",
        "| Class | Resources | Muted | Meaning |",
        "|---|---:|---:|---|",
    ]
    totals, muted = diff.totals, diff.muted_totals
    lines += [f"| {c} | {totals[c]} | {muted[c]} | {CLASS_HELP[c]} |" for c in CLASSES]
    lines.append("")
    for cls in CLASSES:
        items = diff.by_class(cls)
        lines += [f"## {cls} ({len(items)})", "", f"_{CLASS_HELP[cls]}_", ""]
        if not items:
            lines += ["None.", ""]
            continue
        current = ""
        for r in items:
            if r.check_id != current:
                if current:
                    lines.append("")
                current = r.check_id
                lines += [f"### {_md(r.check_id)} {_md(r.check_title)}", ""]
            ident = r.identity
            where = f"{_md(ident['account_id'])} / {_md(ident['region'] or GLOBAL_REGION_LABEL)}"
            extra = []
            if r.severity:
                extra.append(f"severity {_md(r.severity)}")
            if r.muted:
                extra.append("muted")
            if r.gap:
                extra.append(f"gap: {r.gap}")
            reason = (r.head if cls in (NEW, REGRESSED, STILL_OPEN) else r.base) or {}
            line = (
                f"- {_md(ident['resource_name'] or ident['resource_id'])} "
                f"({_md(ident['resource_type'])}, {where})"
            )
            if extra:
                line += f" [{'; '.join(extra)}]"
            if reason.get("reason"):
                line += f": {_md(reason['reason'])}"
            lines.append(line)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


DIFF_FILES = ("diff.json", "diff.csv", "retest.md")


def write_diff(diff: RunDiff, out_dir: Path, force: bool = False) -> Path:
    """Write diff.json, diff.csv and retest.md. Refuses existing output unless ``force``."""
    if not force and out_dir.exists() and any(out_dir.iterdir()):
        raise FileExistsError(f"diff output already exists: {out_dir} (use --force)")
    write_atomic(out_dir / "diff.json", json.dumps(diff.as_dict(), indent=2, default=str) + "\n")
    write_atomic(
        out_dir / "diff.csv", render([r.csv_row() for r in diff.resources], DIFF_CSV_COLUMNS)
    )
    write_atomic(out_dir / "retest.md", render_markdown(diff))
    return out_dir
