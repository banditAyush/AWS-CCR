"""Self-contained HTML executive report (D-083).

One HTML file built from a finished run directory: inline CSS and inline SVG charts,
no external fonts, scripts or images, no JavaScript. The reader prints it to PDF from
the browser (A4 print CSS is included). It is a client deliverable built from a RAW
run, so it carries real identifiers, like the Excel tracker export.

Gaps are always made visible: a missing artifact (older run) is reported as "not
available for this scan", and ERROR checks, unscanned accounts, uncollected sources
and unevaluated attack-path rules are listed under Coverage and limitations. Nothing
absent is ever presented as clean.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from awsccr.core.clock import now
from awsccr.core.provenance import tool_version
from awsccr.reporting.files import write_atomic
from awsccr.reporting.runio import LoadedCheck, LoadedRun
from awsccr.reporting.summary import DONUT_RADIUS, STATUSES, donut
from awsccr.shared.attack_paths import admin_ports

TEMPLATES = Path(__file__).parent / "templates"
TEMPLATE = "executive_report.html.j2"
DEFAULT_NAME = "executive_report.html"

SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
TBD = "TBD"
SEV_ORDER = (*SEVERITIES, TBD)
SEV_RANK = {"Informational": 1, "Low": 2, "Medium": 3, "High": 4, "Critical": 5}
TBD_LABEL = "Severity to be confirmed"
PATH_SEVERITIES = ("Critical", "High", "Medium", "Low")
STATUS_LABELS = {
    "VULNERABLE": "Vulnerable",
    "NOT_VULNERABLE": "Not vulnerable",
    "NOT_APPLICABLE": "Not applicable",
    "MANUAL_REVIEW": "Manual review",
    "ERROR": "Error",
}
IAM_CATEGORY_LABELS = {
    "full_admin": "Full administrator access",
    "privilege_escalation": "Privilege escalation",
    "data_exfiltration": "Data exfiltration",
    "resource_exposure": "Resource exposure",
    "infrastructure_modification": "Infrastructure modification",
    "credentials_exposure": "Credentials exposure",
    "defense_evasion": "Defense evasion (can disable logging or detection)",
}
TOP_RESOURCES = 5  # resource names shown per finding
TOP_ASSETS = 10  # exposed assets / IAM principals shown in the summaries
MAJOR_PATHS = 20  # Critical/High attack paths shown as cards
UNAVAILABLE = "Not available for this scan"


class ReportExistsError(FileExistsError):
    pass


# ------------------------------------------------------------------ helpers


def _truthy(value: Any) -> bool:
    return value is True or str(value).strip().lower() == "true"


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def severity_of(row: dict[str, Any]) -> str:
    """Catalog / context severity of a summary row; anything else is TBD."""
    sev = str(row.get("severity") or "")
    return sev if sev in SEV_RANK else TBD


def option_severities(row: dict[str, Any]) -> list[str]:
    """Distinct severities of the check's rating rows, most severe first."""
    options = (row.get("check") or {}).get("rating_options") or []
    found = {str(o.get("severity") or "") for o in options if isinstance(o, dict)}
    return sorted((s for s in found if s in SEV_RANK), key=lambda s: -SEV_RANK[s])


def sort_rank(row: dict[str, Any]) -> int:
    """Ordering for findings, most severe first.

    A TBD check sorts just below the definite checks of its most severe rating option
    (it may turn out that severe). A TBD check with no readable options sorts just below
    the definite High checks (conservative: never at the bottom).
    """
    sev = severity_of(row)
    if sev != TBD:
        return SEV_RANK[sev] * 2 + 1
    options = option_severities(row)
    return SEV_RANK[options[0]] * 2 if options else SEV_RANK["High"] * 2


def severity_label(sev: str) -> str:
    return TBD_LABEL if sev == TBD else sev


def sev_class(sev: str) -> str:
    return "sev-" + (sev.lower() if sev in SEV_RANK else "tbd")


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _label(text: Any) -> str:
    return str(text or "").replace("_", " ")


def resource_label(resource: dict[str, Any], multi_account: bool, multi_region: bool) -> str:
    name = str(resource.get("resource_name") or resource.get("resource_id") or "unnamed")
    where: list[str] = []
    if multi_account and resource.get("account_id"):
        where.append(str(resource["account_id"]))
    if multi_region and resource.get("region"):
        where.append(str(resource["region"]))
    return f"{name} [{' / '.join(where)}]" if where else name


# ------------------------------------------------------------------ sections


@dataclass
class Scope:
    multi_account: bool
    multi_region: bool


def run_accounts(summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Accounts of the run: ``accounts_status`` when present, else ``run.accounts``."""
    status = summary.get("accounts_status") or {}
    if isinstance(status, dict) and status.get("accounts"):
        return [dict(a) for a in status["accounts"]]
    out = []
    for a in (summary.get("run") or {}).get("accounts") or []:
        out.append({**a, "status": a.get("status") or "SCANNED"})
    return out


def cover(run: LoadedRun, accounts: list[dict[str, Any]], title: str | None) -> dict[str, Any]:
    info = run.info
    prov = info.get("provenance") or {}
    client = str(info.get("client") or "Unknown client")
    return {
        "title": title or f"AWS Configuration Review: {client}",
        "client": client,
        "report_date": now().strftime("%d %B %Y"),
        "started_at": str(info.get("started_at") or "unknown"),
        "ended_at": str(info.get("ended_at") or "unknown"),
        "run_name": run.name,
        "accounts": accounts,
        "account_count": len(accounts),
        "scanned_count": sum(1 for a in accounts if a.get("status") == "SCANNED"),
        "regions": list(info.get("regions") or []),
        "home_region": str(info.get("global_home_region") or ""),
        "tool_version": str(prov.get("tool_version") or "unknown"),
        "git_commit": str(prov.get("git_commit") or "unknown"),
        "catalog_sha256": str(prov.get("catalog_sha256") or "unknown"),
        "checks_config_sha256": str(prov.get("checks_config_sha256") or "unknown"),
        "generator_version": tool_version(),
    }


def finding(check: LoadedCheck, scope: Scope) -> dict[str, Any]:
    row = check.row
    sev = severity_of(row)
    meta = row.get("check") or {}
    vulnerable = check.vulnerable()
    # Unmuted first, so the names shown are the ones still needing action.
    vulnerable.sort(key=lambda r: bool(r.get("mute")))
    names = [
        resource_label(r, scope.multi_account, scope.multi_region)
        + (" (accepted risk)" if r.get("mute") else "")
        for r in vulnerable[:TOP_RESOURCES]
    ]
    affected = _int(row.get("resources_vulnerable")) or len(vulnerable)
    options = option_severities(row) if sev == TBD else []
    return {
        "check_id": check.check_id,
        "title": str(row.get("check_title") or meta.get("title") or check.check_id),
        "service": str(row.get("service") or ""),
        "severity": sev,
        "severity_label": severity_label(sev),
        "options_text": " / ".join(options),
        "affected": affected,
        "muted": _int(row.get("resources_muted")),
        "fully_muted": bool(row.get("fully_muted")),
        "names": names,
        "more": max(affected - len(names), 0),
        "remarks": str(meta.get("remarks") or ""),
        "reason": str(row.get("status_reason") or ""),
        "cis": str(meta.get("cis_reference") or ""),
        "errors": _int(row.get("errors")),
    }


def heatmap(findings: list[dict[str, Any]]) -> dict[str, Any]:
    by_service: dict[str, Counter[str]] = {}
    for f in findings:
        by_service.setdefault(f["service"], Counter())[f["severity"]] += 1
    peak = max((n for c in by_service.values() for n in c.values()), default=0)
    rows: list[dict[str, Any]] = []
    for service, counts in by_service.items():
        cells = []
        for sev in SEV_ORDER:
            n = counts.get(sev, 0)
            level = math.ceil(4 * n / peak) if n and peak else 0
            cells.append({"severity": sev, "count": n, "level": level})
        rows.append({"service": service, "cells": cells, "total": sum(counts.values())})
    rows.sort(
        key=lambda r: (
            [-c["count"] for c in r["cells"]],
            r["service"].lower(),
        )
    )
    return {"rows": rows, "severities": SEV_ORDER}


def status_chart(rows: list[dict[str, Any]]) -> dict[str, Any]:
    counts = Counter(str(r.get("status")) for r in rows)
    segments = donut(counts)
    for s in segments:
        s["label"] = STATUS_LABELS.get(s["status"], s["status"])
    legend = [
        {"status": s, "label": STATUS_LABELS.get(s, s), "count": counts.get(s, 0)} for s in STATUSES
    ]
    return {"segments": segments, "legend": legend, "total": len(rows), "radius": DONUT_RADIUS}


def severity_chart(by_sev: Counter[str]) -> dict[str, Any]:
    peak = max(by_sev.values(), default=0)
    bar_max = 230
    bars = []
    for i, sev in enumerate(SEV_ORDER):
        n = by_sev.get(sev, 0)
        width = round(bar_max * n / peak, 1) if peak else 0
        bars.append(
            {
                "severity": sev,
                "label": "To be confirmed" if sev == TBD else sev,
                "count": n,
                "width": max(width, 2 if n else 0),
                "y": i * 34,
            }
        )
    return {"bars": bars, "height": len(SEV_ORDER) * 34, "bar_max": bar_max}


def exposure_summary(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if doc is None:
        return None
    resources = [r for r in doc.get("resources") or [] if isinstance(r, dict)]
    rows = []
    for r in resources:
        ports = [str(p) for p in r.get("open_ports") or []]
        unknown = str(r.get("open_ports_text") or "") == "unknown"
        admin = admin_ports(ports)
        rows.append(
            {
                "type": str(r.get("resource_type") or ""),
                "exposure_type": _label(r.get("exposure_type")),
                "name": str(r.get("resource_name") or r.get("resource_id") or ""),
                "account_id": str(r.get("account_id") or ""),
                "region": str(r.get("region") or "global"),
                "endpoint": str(r.get("endpoint") or ""),
                "ports": "unknown" if unknown else ("; ".join(ports) or "none open"),
                "admin": bool(admin),
                "unknown": unknown,
                "open": bool(ports),
            }
        )
    rows.sort(key=lambda r: (not r["admin"], not r["unknown"], not r["open"], r["name"]))
    counts = doc.get("counts") or Counter(r["exposure_type"] for r in rows)
    not_collected = list(doc.get("not_collected") or [])
    errors = list(doc.get("errors") or [])
    return {
        "total": len(rows),
        "by_type": [{"label": _label(k), "count": v} for k, v in sorted(counts.items())],
        "admin": sum(1 for r in rows if r["admin"]),
        "unknown": sum(1 for r in rows if r["unknown"]),
        "open": sum(1 for r in rows if r["open"]),
        "top": [r for r in rows if r["admin"] or r["unknown"] or r["open"]][:TOP_ASSETS],
        "not_collected": not_collected,
        "errors": errors,
        "partial": bool(not_collected or errors),
    }


def iam_summary(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if doc is None:
        return None
    findings = [r for r in doc.get("resources") or [] if isinstance(r, dict)]
    admins = [a for a in doc.get("admins") or [] if isinstance(a, dict)]
    principals: dict[str, set[str]] = {}
    privesc: dict[str, dict[str, Any]] = {}
    for f in findings:
        cat = str(f.get("category") or "")
        arn = str(f.get("resource_arn") or f.get("resource_name") or "")
        principals.setdefault(cat, set()).add(arn)
        if cat == "privilege_escalation":
            entry = privesc.setdefault(
                arn,
                {
                    "name": str(f.get("resource_name") or arn),
                    "type": str(f.get("resource_type") or "").removeprefix("iam-"),
                    "account_id": str(f.get("account_id") or ""),
                    "rules": set(),
                },
            )
            entry["rules"].add(str(f.get("rule") or ""))
    counts = doc.get("counts") or Counter(str(f.get("category") or "") for f in findings)
    categories = [
        {
            "label": IAM_CATEGORY_LABELS.get(k, _label(k)),
            "findings": v,
            "principals": len(principals.get(k, set())),
        }
        for k, v in counts.items()
    ]
    top_privesc = sorted(privesc.values(), key=lambda p: (-len(p["rules"]), p["name"]))
    not_collected = list(doc.get("not_collected") or [])
    errors = list(doc.get("errors") or [])
    return {
        "principals_analysed": len(doc.get("principals") or []),
        "admins": len(admins),
        "admin_list": [
            {
                "name": str(a.get("principal_name") or a.get("principal_arn") or ""),
                "type": str(a.get("principal_type") or ""),
                "account_id": str(a.get("account_id") or ""),
            }
            for a in admins[:TOP_ASSETS]
        ],
        "privesc": len(privesc),
        "privesc_list": [
            {**p, "rules": ", ".join(sorted(r for r in p["rules"] if r))}
            for p in top_privesc[:TOP_ASSETS]
        ],
        "categories": categories,
        "accounts_analysed": list(doc.get("accounts_analysed") or []),
        "not_collected": not_collected,
        "errors": errors,
        "partial": bool(not_collected or errors),
        "limitations": [str(x) for x in doc.get("limitations") or []],
    }


def attack_summary(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if doc is None:
        return None
    order = {s: i for i, s in enumerate(PATH_SEVERITIES)}
    paths: list[dict[str, Any]] = []
    for p in doc.get("resources") or []:
        if not isinstance(p, dict):
            continue
        sev = str(p.get("severity") or "")
        paths.append(
            {
                "id": str(p.get("id") or ""),
                "severity": sev if sev in SEV_RANK else TBD,
                "title": str(p.get("title") or p.get("rule") or "Attack path"),
                "narrative": str(p.get("narrative") or ""),
                "account_id": str(p.get("account_id") or ""),
                "region": str(p.get("region") or "global"),
                "accepted": bool(p.get("includes_accepted_risk")),
                "steps": [
                    {
                        "stage": str(s.get("stage") or ""),
                        "name": str(s.get("resource_name") or s.get("resource_id") or ""),
                        "type": str(s.get("resource_type") or ""),
                        "evidence": str(s.get("evidence") or ""),
                        "muted": bool(s.get("muted")),
                    }
                    for s in p.get("steps") or []
                    if isinstance(s, dict)
                ],
                "related": [str(c) for c in p.get("related_check_ids") or []],
                "undetected": p.get("undetected") is True,
                "detection_unknown": p.get("detection_unknown") is True,
                "detection": str((p.get("detection") or {}).get("summary") or ""),
            }
        )
    paths.sort(
        key=lambda p: (
            order.get(str(p["severity"]), -1),
            not p["undetected"],
            str(p["title"]),
            str(p["id"]),
        )
    )
    major = [p for p in paths if p["severity"] in ("Critical", "High", TBD)]
    minor = [p for p in paths if p not in major]
    counts = Counter(p["severity"] for p in paths)
    not_evaluated = [
        {
            "rule": str(n.get("rule") or ""),
            "severity": str(n.get("severity") or ""),
            "title": str(n.get("title") or ""),
            "gaps": len(n.get("gaps") or []),
        }
        for n in doc.get("not_evaluated") or []
        if isinstance(n, dict)
    ]
    return {
        "total": len(paths),
        "counts": [{"severity": s, "count": counts[s]} for s in PATH_SEVERITIES if counts[s]],
        "critical": counts["Critical"],
        "high": counts["High"],
        "major": major[:MAJOR_PATHS],
        "major_hidden": max(len(major) - MAJOR_PATHS, 0),
        "minor": minor + major[MAJOR_PATHS:],
        "not_evaluated": not_evaluated,
        "rules": len(doc.get("rules") or []),
        "partial": bool(not_evaluated),
        "limitations": [str(x) for x in doc.get("limitations") or []],
        "undetected": sum(1 for p in paths if p["undetected"]),
        "detection_unknown": sum(1 for p in paths if p["detection_unknown"]),
        "has_detection": any("undetected" in p for p in doc.get("resources") or []),
    }


def accepted_risks(run: LoadedRun, scope: Scope) -> dict[str, Any]:
    rows = []
    for check in run.checks.values():
        if not _int(check.row.get("resources_muted")):
            continue
        for r in check.vulnerable():
            mute = r.get("mute")
            if not isinstance(mute, dict):
                continue
            rows.append(
                {
                    "check_id": check.check_id,
                    "title": str(check.row.get("check_title") or ""),
                    "resource": resource_label(r, scope.multi_account, scope.multi_region),
                    "reason": str(mute.get("reason") or ""),
                    "approved_by": str(mute.get("approved_by") or ""),
                    "expires": str(mute.get("expires") or ""),
                }
            )
    mutelist = run.summary.get("mutelist")
    applied = isinstance(mutelist, dict)
    ml = mutelist if isinstance(mutelist, dict) else {}
    return {
        "applied": applied,
        "rows": rows,
        "entries": _int(ml.get("entries")),
        "active": _int(ml.get("active")),
        "evaluated_on": str(ml.get("evaluated_on") or ""),
        "expired": [e for e in ml.get("expired") or [] if isinstance(e, dict)],
        "unused": [e for e in ml.get("unused") or [] if isinstance(e, dict)],
    }


def coverage(
    run: LoadedRun,
    accounts: list[dict[str, Any]],
    exposure: dict[str, Any] | None,
    iam: dict[str, Any] | None,
    attack: dict[str, Any] | None,
) -> dict[str, Any]:
    rows = list(run.summary.get("checks") or [])

    def brief(r: dict[str, Any]) -> dict[str, Any]:
        return {
            "check_id": str(r.get("check_id") or ""),
            "title": str(r.get("check_title") or ""),
            "service": str(r.get("service") or ""),
            "reason": str(r.get("status_reason") or ""),
            "errors": _int(r.get("errors")),
            "report": _truthy(r.get("report")),
        }

    error_checks = [brief(r) for r in rows if r.get("status") == "ERROR"]
    partial_checks = [
        brief(r) for r in rows if r.get("status") != "ERROR" and _int(r.get("errors")) > 0
    ]
    manual = [brief(r) for r in rows if r.get("status") == "MANUAL_REVIEW"]
    unscanned = [
        {
            "name": str(a.get("name") or ""),
            "account_id": str(a.get("account_id") or ""),
            "status": str(a.get("status") or ""),
            "detail": str(a.get("reason") or a.get("error") or a.get("error_type") or ""),
        }
        for a in accounts
        if a.get("status") != "SCANNED"
    ]
    skipped_regions = [
        {
            "account_id": str(a.get("account_id") or a.get("name") or ""),
            "regions": ", ".join(str(x) for x in a.get("skipped_regions") or []),
        }
        for a in (run.info.get("accounts") or [])
        if a.get("skipped_regions")
    ]
    missing = [
        name
        for name, doc in (
            ("Exposure inventory", exposure),
            ("IAM privilege analysis", iam),
            ("Attack-path analysis", attack),
        )
        if doc is None
    ]
    postprocess = [
        {"step": str(e.get("step") or ""), "error": str(e.get("error") or "")}
        for e in run.summary.get("postprocess_errors") or []
        if isinstance(e, dict)
    ]
    disabled = [str(x) for x in run.info.get("disabled_checks") or []]
    gaps = (
        len(error_checks)
        + len(partial_checks)
        + len(unscanned)
        + len(skipped_regions)
        + len(missing)
        + len(postprocess)
        + bool(exposure and exposure["partial"])
        + bool(iam and iam["partial"])
        + bool(attack and attack["partial"])
    )
    return {
        "error_checks": error_checks,
        "partial_checks": partial_checks,
        "manual": manual,
        "unscanned": unscanned,
        "skipped_regions": skipped_regions,
        "missing": missing,
        "postprocess": postprocess,
        "disabled": disabled,
        "gaps": gaps,
    }


def _detection_sentence(attack: dict[str, Any]) -> str:
    """One sentence on whether the paths would be noticed (D-092); empty for older scans."""
    if not attack["has_detection"]:
        return ""
    n, unknown = attack["undetected"], attack["detection_unknown"]
    if n:
        text = (
            f" {n} of them would likely go unnoticed: CloudTrail does not log there, or "
            "GuardDuty is off and no CloudTrail alarm is set"
        )
    else:
        text = " None of them is where logging and detection were found to be off"
    if unknown:
        text += f"; for {unknown}, the logging and detection checks did not run or could not decide"
    return text + "."


def bullets(
    kpi: dict[str, Any],
    exposure: dict[str, Any] | None,
    iam: dict[str, Any] | None,
    attack: dict[str, Any] | None,
    cov: dict[str, Any],
) -> list[str]:
    """3-5 plain-English sentences for the executive summary. Gaps are never dropped."""
    out: list[str] = []
    vuln = kpi["vulnerable"]
    if vuln:
        sev = kpi["by_severity"]
        parts = [f"{sev[s]} rated {s}" for s in ("Critical", "High") if sev.get(s)]
        lead = f"{vuln} of {kpi['reported']} reported checks found vulnerable resources"
        out.append(lead + (f", {' and '.join(parts)}." if parts else "."))
        if sev.get(TBD):
            n = sev[TBD]
            out.append(
                f"{_plural(n, 'finding')} {'needs' if n == 1 else 'need'} the reviewer to "
                "confirm severity, because the rating depends on context."
            )
    else:
        out.append(
            f"None of the {kpi['reported']} reported checks found vulnerable resources "
            "in the data that could be collected."
        )
    if attack is None:
        out.append("Attack-path analysis is not available for this scan.")
    elif attack["total"]:
        sev_parts = [f"{c['count']} {c['severity']}" for c in attack["counts"]]
        out.append(
            f"{_plural(attack['total'], 'attack path')} chain findings together "
            f"({', '.join(sev_parts)})." + _detection_sentence(attack)
        )
    else:
        note = " (some rules could not be fully evaluated)" if attack["partial"] else ""
        out.append(f"No attack paths were found in the collected data{note}.")
    if exposure is None:
        out.append("The internet exposure inventory is not available for this scan.")
    else:
        text = f"{_plural(exposure['total'], 'internet-exposed asset')}"
        if exposure["admin"]:
            text += f", {exposure['admin']} with SSH or RDP open to the internet"
        if exposure["unknown"]:
            text += f", {exposure['unknown']} with open ports that could not be determined"
        out.append(text + ".")
    if iam is not None and (iam["admins"] or iam["privesc"]):
        out.append(
            f"{_plural(iam['admins'], 'IAM principal')} "
            f"{'has' if iam['admins'] == 1 else 'have'} full administrator access and "
            f"{iam['privesc']} can escalate their own privileges."
        )
    gap_parts = []
    if cov["error_checks"]:
        gap_parts.append(f"{_plural(len(cov['error_checks']), 'check')} could not complete")
    if cov["unscanned"]:
        n = len(cov["unscanned"])
        gap_parts.append(f"{_plural(n, 'account')} {'was' if n == 1 else 'were'} not scanned")
    if cov["partial_checks"]:
        gap_parts.append(
            f"{_plural(len(cov['partial_checks']), 'check')} had errors in some locations"
        )
    gap = (
        "Coverage gaps: " + "; ".join(gap_parts) + ". Results for these are unknown, not clean."
        if gap_parts
        else ""
    )
    limit = 4 if gap else 5
    out = out[:limit]
    if gap:
        out.append(gap)
    return out


# ------------------------------------------------------------------ build


def report_data(run: LoadedRun, *, title: str | None = None) -> dict[str, Any]:
    """Everything the template needs, as plain data."""
    rows = list(run.summary.get("checks") or [])
    accounts = run_accounts(run.summary)
    scope = Scope(
        multi_account=len({a.get("account_id") for a in accounts if a.get("status") == "SCANNED"})
        > 1,
        multi_region=len(run.info.get("regions") or []) > 1,
    )
    reported = [c for c in run.checks.values() if _truthy(c.row.get("report"))]
    not_reported = [c for c in run.checks.values() if not _truthy(c.row.get("report"))]
    vulnerable = sorted(
        (c for c in reported if c.status == "VULNERABLE"),
        key=lambda c: (-sort_rank(c.row), c.check_id),
    )
    findings = [finding(c, scope) for c in vulnerable]
    by_sev: Counter[str] = Counter(f["severity"] for f in findings)
    statuses = Counter(str(r.get("status")) for r in rows)
    kpi = {
        "checks_run": len(rows),
        "reported": len(reported),
        "not_reported": len(not_reported),
        "vulnerable": len(findings),
        "by_severity": {s: by_sev.get(s, 0) for s in SEV_ORDER},
        "errors": statuses.get("ERROR", 0),
        "manual": statuses.get("MANUAL_REVIEW", 0),
        "not_vulnerable": statuses.get("NOT_VULNERABLE", 0),
        "resources": sum(f["affected"] for f in findings),
    }
    exposure = exposure_summary(run.artifact("exposure"))
    iam = iam_summary(run.artifact("iam_analysis"))
    attack = attack_summary(run.artifact("attack_paths"))
    cov = coverage(run, accounts, exposure, iam, attack)
    appendix = [
        {
            "check_id": str(r.get("check_id") or ""),
            "title": str(r.get("check_title") or ""),
            "service": str(r.get("service") or ""),
            "severity": severity_of(r),
            "severity_label": "TBD" if severity_of(r) == TBD else severity_of(r),
            "status": str(r.get("status") or ""),
            "status_label": STATUS_LABELS.get(str(r.get("status")), str(r.get("status"))),
            "affected": _int(r.get("resources_vulnerable")),
            "report": _truthy(r.get("report")),
        }
        for r in sorted(rows, key=lambda r: str(r.get("check_id")))
    ]
    return {
        "cover": cover(run, accounts, title),
        "kpi": kpi,
        "bullets": bullets(kpi, exposure, iam, attack, cov),
        "status_chart": status_chart(rows),
        "severity_chart": severity_chart(by_sev),
        "findings": findings,
        "heatmap": heatmap(findings),
        "exposure": exposure,
        "iam": iam,
        "attack": attack,
        "accepted": accepted_risks(run, scope),
        "coverage": cov,
        "appendix": appendix,
        "not_reported": [
            {
                "check_id": c.check_id,
                "title": str(c.row.get("check_title") or ""),
                "status": STATUS_LABELS.get(c.status, c.status),
            }
            for c in sorted(not_reported, key=lambda c: c.check_id)
        ],
        "severities": SEV_ORDER,
        "unavailable": UNAVAILABLE,
        "tbd_label": TBD_LABEL,
    }


def _environment() -> Environment:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["sevclass"] = sev_class
    env.filters["sevlabel"] = severity_label
    return env


def build_report(run: LoadedRun, *, title: str | None = None) -> str:
    """Render the executive report for a loaded run as one self-contained HTML string."""
    return _environment().get_template(TEMPLATE).render(**report_data(run, title=title))


def write_report_html(
    run: LoadedRun, out: Path, *, title: str | None = None, force: bool = False
) -> Path:
    """Write the report to ``out``. Refuses to overwrite an existing file without force."""
    if out.exists() and not force:
        raise ReportExistsError(f"{out} already exists (use --force to overwrite)")
    write_atomic(out, build_report(run, title=title))
    return out
