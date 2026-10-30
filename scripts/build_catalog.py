"""Build ``data/checks_catalog.csv`` from the review tracker's Test Cases sheet.

Idempotent: an existing catalog is matched by (service, title) and its IDs and
module names are kept. New test cases get the next free number for their
service prefix; catalog rows missing from the tracker are marked retired. IDs
are never renumbered or reused.

Judgment calls encoded in the tables below are logged in ``docs/DECISIONS.md``.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import openpyxl

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TRACKER = REPO_ROOT / "data" / "source" / "AWS_Config_Review_Tracker_Master.xlsx"
DEFAULT_CATALOG = REPO_ROOT / "data" / "checks_catalog.csv"
DEFAULT_REVIEW = REPO_ROOT / "docs" / "CATALOG_REVIEW.md"

SHEET = "Test Cases"
HEADER_ROW = 2
FIRST_DATA_ROW = 3
EXPECTED_HEADERS = (
    "S. No.",
    "Service",
    "Test Case",
    "Condition",
    "Impact",
    "Likelihood",
    "Severity",
    "Remarks",
)
EXPECTED_TEST_CASES = 189
EXPECTED_SERVICES = 44

COLUMNS = [
    "check_id",
    "service",
    "service_prefix",
    "scope",
    "title",
    "module_name",
    "severity",
    "rating_rows",
    "automation",
    "report",
    "remarks",
    "cis_reference",
    "owner_check_id",
    "source_row",
    "retired",
]

# Tracker service name -> ID prefix (runbook Phase 1.3).
SERVICE_PREFIX: dict[str, str] = {
    "EC2": "EC2",
    "IAM": "IAM",
    "S3": "S3",
    "RDS": "RDS",
    "AWS Lambda": "LAMBDA",
    "EKS": "EKS",
    "VPC": "VPC",
    "CloudFormation": "CFN",
    "API Gateway": "APIGW",
    "CloudTrail": "CT",
    "CloudWatch": "CW",
    "AWS Cert Manager": "ACM",
    "Elastic Beanstalk": "EB",
    "CloudFront": "CF",
    "AWS Config": "CONFIG",
    "Route 53": "R53",
    "AWS KMS": "KMS",
    "SNS": "SNS",
    "SQS": "SQS",
    "ELB": "ELB",
    "ELBv2 only": "ELBV2",
    "SES": "SES",
    "Secrets Manager": "SM",
    "Security Hub": "SECHUB",
    "DynamoDB": "DDB",
    "ECR": "ECR",
    "Redshift": "REDSHIFT",
    "Glue": "GLUE",
    "AWS SSM": "SSM",
    "EFS": "EFS",
    "AWS Inspector": "INSPECTOR",
    "AWS GuardDuty": "GUARDDUTY",
    "Network Firewall": "NFW",
    "SageMaker": "SAGEMAKER",
    "EMR": "EMR",
    "ASG": "ASG",
    "Workspaces": "WORKSPACES",
    "Kinesis": "KINESIS",
    "WAF": "WAF",
    "AppFlow": "APPFLOW",
    "Backup": "BACKUP",
    "Amazon MQ": "MQ",
    "Amazon Neptune": "NEPTUNE",
    "ECS (container)": "ECS",
}

# Service default scope (D-004). S3 is global listing with per-bucket region
# resolution; WAF is regional plus a CloudFront-scope pass (D-005).
GLOBAL_SERVICES = {"IAM", "CF", "R53", "S3"}

# Per-check scope overrides, keyed by (tracker service, tracker title) (D-006).
SCOPE_OVERRIDES: dict[tuple[str, str], tuple[str, str]] = {
    ("IAM", "IAM Access Analyzer Disabled"): (
        "regional",
        "Access Analyzer analyzers are created per region.",
    ),
    ("IAM", "Cloudtrail Logging is disabled"): (
        "regional",
        "Owned by CloudTrail (regional); trails and their status are evaluated per region.",
    ),
    ("CloudTrail", "Global Services Logging Disabled"): (
        "global",
        "Account-wide property: one describe_trails call with shadow trails covers every "
        "region's trails.",
    ),
    ("CloudTrail", "Global Services logging duplicated"): (
        "global",
        "Counts trails with global service events across the whole account.",
    ),
}

# Automation overrides where the remark wording is not a plain "manual" keyword
# (D-007). Value: (automation, justification).
AUTOMATION_OVERRIDES: dict[tuple[str, str], tuple[str, str]] = {
    ("IAM", "Cross-account Role setup without ExternalID or MFA"): (
        "partial",
        "Remark requires that iam:UpdateAssumeRolePolicy is denied to non-admins; "
        "who can modify trust policies needs reviewer confirmation.",
    ),
    ("API Gateway", "API Gateway access unrestricted"): (
        "partial",
        "Condition 'This depends on context' and remark asks to check policy and "
        "endpoint type; reviewer confirms intent.",
    ),
    ("CloudFront", "Field-level encryption disabled"): (
        "partial",
        "Remark: only relevant if the application submits data via POST, which the API cannot see.",
    ),
    ("ASG", "Secrets present in Launch template user data"): (
        "partial",
        "No remark, but it is the same secret-pattern scan as EC2 'Sensitive Data in "
        "Instance User Data', which the tracker marks for manual verification.",
    ),
}

# Remark keywords that make a check non-automated. "manual" covers every
# tracker remark that asks for manual verification.
MANUAL_KEYWORDS = ("manual",)
DO_NOT_REPORT_KEYWORD = "do not report"

# Overlap groups (runbook Phase 1.4, D-008). Owner first, members after.
OVERLAP_GROUPS: list[tuple[str, tuple[str, str], list[tuple[str, str]]]] = [
    (
        "Security-group exposure (shared/security_groups.py)",
        ("EC2", "Security Groups with unrestricted access to Common Admin Ports"),
        [
            ("EC2", "Security Group Allows unrestricted access to Service Ports"),
            ("RDS", "RDS SG allowing unrestricted access"),
            ("EKS", "EKS Security group overly permissive"),
            ("ELB", "Review ELB security groups for unrestricted access"),
            ("Redshift", "Attached Security Group allows unrestricted traffic"),
        ],
    ),
    (
        "CloudTrail logging (shared/cloudtrail.py)",
        ("CloudTrail", "Trail disabled"),
        [("IAM", "Cloudtrail Logging is disabled")],
    ),
    (
        "WAF not in use (shared/waf.py)",
        ("WAF", "WAF is not in use"),
        [
            ("API Gateway", "AWS WAF not in use"),
            ("CloudFront", "Distribution Not integrated with WAF"),
        ],
    ),
    (
        "Public cluster exposure (shared/public_exposure.py)",
        ("Redshift", "Cluster Publicly Accessible"),
        [("EMR", "Cluster Publicly Accessible")],
    ),
    (
        "Backup disabled (shared/backup.py)",
        ("RDS", "Backups Disabled"),
        [
            ("EFS", "Backup Disabled"),
            ("DynamoDB", "Backup and Restore not enabled"),
        ],
    ),
    (
        "S3 bucket public access (services/s3)",
        ("S3", "S3 Bucket Public Access"),
        [("CloudTrail", "CloudTrail bucket publicly accessible")],
    ),
    (
        "S3 MFA delete (services/s3)",
        ("S3", "MFA Delete Not Enabled"),
        [("CloudTrail", "CloudTrail bucket MFA Delete Disabled")],
    ),
    (
        "Load balancer access logging (services/elb)",
        ("ELB", "ELB Access Logging Disabled"),
        [("Elastic Beanstalk", "Access Logging Disabled for Beanstalk ALB")],
    ),
    (
        "User-data secret scan (shared/user_data_secrets.py)",
        ("EC2", "Sensitive Data in Instance User Data"),
        [("ASG", "Secrets present in Launch template user data")],
    ),
    (
        "Overly permissive IAM policy evaluation (shared/iam_policy.py)",
        ("IAM", "Overly permissive IAM policies for IAM User"),
        [
            ("AWS Lambda", "Function with Admin privileges"),
            ("EKS", "Node Group IAM Policies Too Permissive"),
            ("CloudFormation", "Stack IAM Role Overly Permissive"),
        ],
    ),
]


@dataclass
class RatingRow:
    condition: str | None
    impact: str | None
    likelihood: str | None
    severity: str | None

    def as_dict(self) -> dict[str, str | None]:
        return {
            "condition": self.condition,
            "impact": self.impact,
            "likelihood": self.likelihood,
            "severity": self.severity,
        }


@dataclass
class TestCase:
    service: str
    title: str
    source_row: int
    s_no: Any
    rating_rows: list[RatingRow] = field(default_factory=list)
    remarks: list[tuple[int, str]] = field(default_factory=list)
    stray_s_no: list[tuple[int, Any]] = field(default_factory=list)


@dataclass
class ParseResult:
    test_cases: list[TestCase]
    headers: tuple[Any, ...]
    anomalies: list[str]


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value if value.strip() else None
    return str(value)


def parse_tracker(path: Path) -> ParseResult:
    """Parse the Test Cases sheet into test cases (read-only; never saves)."""
    wb = openpyxl.load_workbook(path, read_only=False, data_only=True)
    if SHEET not in wb.sheetnames:
        raise ValueError(f"sheet {SHEET!r} not found in {path}")
    ws = wb[SHEET]
    headers = tuple(c.value for c in ws[HEADER_ROW][: len(EXPECTED_HEADERS)])
    anomalies: list[str] = []
    if headers != EXPECTED_HEADERS:
        anomalies.append(f"Header row {HEADER_ROW} differs from expected: {headers!r}")

    cases: list[TestCase] = []
    service: str | None = None
    current: TestCase | None = None
    for row_idx, row in enumerate(
        ws.iter_rows(min_row=FIRST_DATA_ROW, max_col=8, values_only=True), start=FIRST_DATA_ROW
    ):
        s_no, svc, title, cond, impact, likelihood, severity, remark = (list(row) + [None] * 8)[:8]
        if all(_clean(v) is None for v in (s_no, svc, title, cond, impact, likelihood, severity)):
            if _clean(remark) is not None:
                anomalies.append(f"Row {row_idx}: remark on an otherwise empty row ignored")
            continue
        if _clean(svc) is not None:
            service = str(svc).strip()
        if _clean(title) is not None:
            if service is None:
                raise ValueError(f"row {row_idx}: test case before any service")
            current = TestCase(service=service, title=str(title), source_row=row_idx, s_no=s_no)
            cases.append(current)
        elif current is None:
            raise ValueError(f"row {row_idx}: condition row before any test case")
        elif _clean(s_no) is not None:
            current.stray_s_no.append((row_idx, s_no))
        current.rating_rows.append(
            RatingRow(
                condition=_clean(cond),
                impact=_clean(impact),
                likelihood=_clean(likelihood),
                severity=_clean(severity),
            )
        )
        if _clean(remark) is not None:
            current.remarks.append((row_idx, str(remark).strip()))
    return ParseResult(test_cases=cases, headers=headers, anomalies=anomalies)


def slugify(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")
    if not slug:
        slug = "check"
    if slug[0].isdigit():
        slug = f"c_{slug}"
    return slug


def derive_severity(rows: list[RatingRow]) -> str:
    severities = {r.severity for r in rows}
    if len(severities) == 1:
        (only,) = severities
        if only is not None:
            return only
    return "TBD"


def derive_automation(case: TestCase) -> tuple[str, str]:
    """Return (automation, trigger) for a test case."""
    override = AUTOMATION_OVERRIDES.get((case.service, case.title))
    if override:
        return override
    for row, text in case.remarks:
        if any(k in text.lower() for k in MANUAL_KEYWORDS):
            return "partial", f"row {row}: {text}"
    return "automated", ""


def derive_report(case: TestCase) -> tuple[bool, str]:
    for row, text in case.remarks:
        if DO_NOT_REPORT_KEYWORD in text.lower():
            return False, f"row {row}: {text}"
    return True, ""


def derive_scope(case: TestCase, prefix: str) -> tuple[str, str]:
    override = SCOPE_OVERRIDES.get((case.service, case.title))
    if override:
        return override
    return ("global" if prefix in GLOBAL_SERVICES else "regional"), ""


def load_catalog(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _key(service: str, title: str, occurrence: int) -> tuple[str, str, int]:
    return (service, title, occurrence)


def build_rows(
    cases: list[TestCase], existing: list[dict[str, str]]
) -> tuple[list[dict[str, str]], list[str]]:
    """Merge parsed test cases with an existing catalog. Returns (rows, notes)."""
    notes: list[str] = []
    unknown = sorted({c.service for c in cases} - SERVICE_PREFIX.keys())
    if unknown:
        raise ValueError(f"no ID prefix for tracker services: {unknown}; extend SERVICE_PREFIX")

    existing_by_key: dict[tuple[str, str, int], dict[str, str]] = {}
    seen: Counter[tuple[str, str]] = Counter()
    for row in existing:
        seen[(row["service"], row["title"])] += 1
        existing_by_key[
            _key(row["service"], row["title"], seen[(row["service"], row["title"])])
        ] = row

    max_num: dict[str, int] = defaultdict(int)
    used_modules: dict[str, set[str]] = defaultdict(set)
    for row in existing:
        prefix, _, num = row["check_id"].rpartition("-")
        max_num[prefix] = max(max_num[prefix], int(num))
        used_modules[row["service_prefix"]].add(row["module_name"])

    out: list[dict[str, str]] = []
    matched: set[tuple[str, str, int]] = set()
    occurrences: Counter[tuple[str, str]] = Counter()
    id_by_title: dict[tuple[str, str], str] = {}
    for case in cases:
        prefix = SERVICE_PREFIX[case.service]
        occurrences[(case.service, case.title)] += 1
        key = _key(case.service, case.title, occurrences[(case.service, case.title)])
        prior = existing_by_key.get(key)
        if prior is not None:
            matched.add(key)
            check_id = prior["check_id"]
            module = prior["module_name"]
        else:
            max_num[prefix] += 1
            check_id = f"{prefix}-{max_num[prefix]:02d}"
            base = slugify(case.title)
            module = base
            n = 2
            while module in used_modules[prefix]:
                module = f"{base}_{n}"
                n += 1
            if module != base:
                notes.append(f"module_name collision in {prefix}: {case.title!r} -> {module}")
            used_modules[prefix].add(module)
        id_by_title.setdefault((case.service, case.title), check_id)
        automation, _ = derive_automation(case)
        report, _ = derive_report(case)
        scope, _ = derive_scope(case, prefix)
        out.append(
            {
                "check_id": check_id,
                "service": case.service,
                "service_prefix": prefix,
                "scope": scope,
                "title": case.title,
                "module_name": module,
                "severity": derive_severity(case.rating_rows),
                "rating_rows": json.dumps(
                    [r.as_dict() for r in case.rating_rows], ensure_ascii=False
                ),
                "automation": automation,
                "report": "true" if report else "false",
                "remarks": " | ".join(text for _, text in case.remarks),
                "cis_reference": prior["cis_reference"] if prior else "",
                "owner_check_id": "",
                "source_row": str(case.source_row),
                "retired": "false",
            }
        )

    for _, owner_key, members in OVERLAP_GROUPS:
        owner_id = id_by_title.get(owner_key)
        if owner_id is None:
            notes.append(f"overlap owner not in tracker: {owner_key}")
            continue
        for member in members:
            member_id = id_by_title.get(member)
            if member_id is None:
                notes.append(f"overlap member not in tracker: {member}")
                continue
            for row in out:
                if row["check_id"] == member_id:
                    row["owner_check_id"] = owner_id

    for key, row in existing_by_key.items():
        if key not in matched:
            retired = dict(row)
            retired["retired"] = "true"
            retired["source_row"] = ""
            out.append(retired)
            if row.get("retired") != "true":
                notes.append(f"retired {row['check_id']} ({row['title']!r}): not in tracker")
    return out, notes


def write_catalog(rows: list[dict[str, str]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".csv.tmp")
    with tmp.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({c: row.get(c, "") for c in COLUMNS})
    tmp.replace(path)


# --------------------------------------------------------------------------- review


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_review(parsed: ParseResult, rows: list[dict[str, str]], notes: list[str]) -> str:
    cases = parsed.test_cases
    by_key = {(c.service, c.title): c for c in cases}
    active = [r for r in rows if r["retired"] != "true"]
    services = list(dict.fromkeys(r["service"] for r in active))
    lines: list[str] = ["# Catalog review", ""]
    lines.append(
        "Generated by `scripts/build_catalog.py` from the Test Cases sheet. Do not edit by hand."
    )
    lines += ["", "## Totals", ""]
    lines.append(
        f"- Test cases: **{len(active)}** (expected {EXPECTED_TEST_CASES}, "
        f"difference {len(active) - EXPECTED_TEST_CASES:+d})"
    )
    lines.append(
        f"- Services: **{len(services)}** (expected {EXPECTED_SERVICES}, "
        f"difference {len(services) - EXPECTED_SERVICES:+d})"
    )
    retired = [r for r in rows if r["retired"] == "true"]
    lines.append(f"- Retired rows: {len(retired)}")
    sev = Counter("TBD" if r["severity"] == "TBD" else "applied" for r in active)
    lines.append(f"- Severity applied: {sev['applied']}, TBD: {sev['TBD']}")
    auto = Counter(r["automation"] for r in active)
    lines.append(
        "- Automation: " + ", ".join(f"{k} {auto[k]}" for k in ("automated", "partial", "manual"))
    )
    lines.append(
        f"- Header row: {'as expected' if parsed.headers == EXPECTED_HEADERS else parsed.headers}"
    )

    lines += ["", "## Per-service counts, prefix and scope", ""]
    lines.append("| Service (tracker) | Prefix | Default scope | Checks | IDs |")
    lines.append("|---|---|---|---|---|")
    for svc in services:
        svc_rows = [r for r in active if r["service"] == svc]
        prefix = svc_rows[0]["service_prefix"]
        default = "global" if prefix in GLOBAL_SERVICES else "regional"
        if prefix == "WAF":
            default = "regional + CloudFront-scope pass"
        ids = f"{svc_rows[0]['check_id']} .. {svc_rows[-1]['check_id']}"
        lines.append(f"| {svc} | {prefix} | {default} | {len(svc_rows)} | {ids} |")

    lines += ["", "## Scope overrides", ""]
    lines.append("| ID | Title | Scope | Reason |")
    lines.append("|---|---|---|---|")
    for r in active:
        ov = SCOPE_OVERRIDES.get((r["service"], r["title"]))
        if ov:
            lines.append(f"| {r['check_id']} | {_md_escape(r['title'])} | {ov[0]} | {ov[1]} |")

    lines += ["", "## Non-automated checks", ""]
    lines.append("| ID | Title | Automation | Trigger |")
    lines.append("|---|---|---|---|")
    for r in active:
        if r["automation"] != "automated":
            _, trigger = derive_automation(by_key[(r["service"], r["title"])])
            lines.append(
                f"| {r['check_id']} | {_md_escape(r['title'])} | {r['automation']} | "
                f"{_md_escape(trigger)} |"
            )

    lines += ["", "## Remarks reviewed and left automated", ""]
    lines.append("| ID | Title | Remark | Why automated |")
    lines.append("|---|---|---|---|")
    for r in active:
        if r["automation"] == "automated" and r["remarks"]:
            lines.append(
                f"| {r['check_id']} | {_md_escape(r['title'])} | {_md_escape(r['remarks'])} | "
                "No manual-verification wording; the remark is context, a reference, or "
                "detection guidance the API can satisfy. |"
            )

    lines += ["", "## report = false", ""]
    for r in active:
        if r["report"] == "false":
            _, trigger = derive_report(by_key[(r["service"], r["title"])])
            lines.append(f"- {r['check_id']} {r['title']}: {trigger}")

    lines += ["", "## Severity TBD (ratings differ by context)", ""]
    for r in active:
        if r["severity"] == "TBD":
            sevs = [x["severity"] for x in json.loads(r["rating_rows"])]
            lines.append(f"- {r['check_id']} {r['title']}: {sevs}")

    lines += ["", "## Overlap groups", ""]
    id_of = {(r["service"], r["title"]): r["check_id"] for r in active}
    for name, owner, members in OVERLAP_GROUPS:
        member_txt = ", ".join(f"{id_of.get(m, '?')} ({m[1]})" for m in members)
        lines.append(
            f"- **{name}**: owner {id_of.get(owner, '?')} ({owner[1]}); members: {member_txt}"
        )

    lines += ["", "## Tracker anomalies", ""]
    for a in parsed.anomalies:
        lines.append(f"- {a}")
    no_sno = [c for c in cases if _clean(c.s_no) is None]
    if no_sno:
        lines.append("- Test cases with no S. No. on their own row:")
        for c in no_sno:
            stray = (
                f" (S. No. {c.stray_s_no[0][1]} appears on row {c.stray_s_no[0][0]})"
                if c.stray_s_no
                else ""
            )
            lines.append(f"  - row {c.source_row}: {c.service} / {c.title!r}{stray}")
    stray_only = [c for c in cases if _clean(c.s_no) is not None and c.stray_s_no]
    for c in stray_only:
        lines.append(
            f"- Row {c.source_row} {c.title!r}: extra S. No. on condition rows {c.stray_s_no}"
        )
    nums = [int(c.s_no) for c in cases if isinstance(c.s_no, int | float)]
    nums += [int(s[1]) for c in cases for s in c.stray_s_no if isinstance(s[1], int | float)]
    if nums:
        missing = sorted(set(range(1, max(nums) + 1)) - set(nums))
        lines.append(
            f"- S. No. values range 1..{max(nums)}; numbers never used: {missing or 'none'}"
        )
    dupes = Counter((c.service, c.title) for c in cases)
    for (svc, title), n in dupes.items():
        if n > 1:
            lines.append(f"- Duplicate title within {svc}: {title!r} x{n}")
    cross = Counter(c.title.strip().lower() for c in cases)
    for title, n in sorted(cross.items()):
        if n > 1:
            svcs = [c.service for c in cases if c.title.strip().lower() == title]
            lines.append(f"- Same title in several services: {title!r} in {svcs}")
    for c in cases:
        if c.title != c.title.strip():
            lines.append(f"- Leading/trailing whitespace in title (preserved): {c.title!r}")
        if all(r.severity is None for r in c.rating_rows):
            lines.append(f"- No rating values: {c.service} / {c.title!r} (severity TBD)")
        if any(r.severity in {"N/A", "None"} for r in c.rating_rows):
            lines.append(
                f"- Non-standard rating value in {c.service} / {c.title!r}: "
                f"{[r.as_dict() for r in c.rating_rows]}"
            )
    lines.append(
        "- Possible typos (preserved as-is): "
        + ", ".join(repr(t) for t in TYPO_WATCHLIST if any(c.title == t for c in cases))
    )
    lines.append(
        "- Remark placement: the password-policy remark ('Strong policy - 14 chars min ...') "
        "sits on 'IAM Access Keys Not Rotated' (row 41), one row below 'Weak password policy "
        "Configured'. Treated as the password-policy requirement (D-010)."
    )
    lines.append(
        "- Remark mismatch: 'CloudTrail bucket publicly accessible' carries a remark about "
        "enabling S3 access logging on the trail bucket (D-011)."
    )
    lines.append(
        "- Service name 'ELBv2 only' kept verbatim in the catalog `service` column; prefix ELBV2."
    )
    lines.append(
        "- SNS 'SNS Topic Publicly Accessible for Publishing/Subscription' and 'SNS Topic Exposed' "
        "have identical conditions and ratings; kept as two checks."
    )
    if notes:
        lines += ["", "## Build notes", ""]
        lines += [f"- {n}" for n in notes]
    lines.append("")
    return "\n".join(lines)


TYPO_WATCHLIST = (
    "Sagemaker instance public internet acces",
    "Data CataLog Encryption",
    "Cloudtrail Logging is disabled",
    "Parameter encryption ",
    "Database Encryption ",
    "HTTPS not enforced for Beanstalk Load balancers.",
    "Default NACLs in use as it is",
    "Default unchanged Sec Group in Use with EC2 instance",
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--tracker", type=Path, default=DEFAULT_TRACKER)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--review", type=Path, default=DEFAULT_REVIEW)
    parser.add_argument("--no-review", action="store_true")
    args = parser.parse_args(argv)

    parsed = parse_tracker(args.tracker)
    rows, notes = build_rows(parsed.test_cases, load_catalog(args.catalog))
    write_catalog(rows, args.catalog)
    if not args.no_review:
        args.review.parent.mkdir(parents=True, exist_ok=True)
        args.review.write_text(render_review(parsed, rows, notes), encoding="utf-8")
    active = [r for r in rows if r["retired"] != "true"]
    print(
        f"catalog: {len(active)} active, {len(rows) - len(active)} retired, "
        f"{len({r['service'] for r in active})} services -> {args.catalog}"
    )
    for n in notes:
        print(f"note: {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
