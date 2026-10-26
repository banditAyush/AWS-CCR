# AWS-CCR: Plan (approved)

Private template repo for automated AWS configuration review, driven by the consultant's tracker and CIS guidance. Python 3.12 + boto3.

Decisions in this document are approved by the user. Do not change them without asking.

## 1. Source analysis (from the tracker)

- 174 test cases across 43 services. Largest: IAM (17), EC2 (11), RDS (14), S3 (9).
- Conditions are mostly business context ("critical data", "public-facing"), which the API cannot see. Hence the severity handling in section 4.
- Some checks are partly manual (Lambda resource policies, RDS CMK, user-data secrets). One is marked DO NOT REPORT.
- Several checks overlap across services (WAF not in use, public clusters, backups disabled, CloudTrail logging).
- `Sheet1` in the tracker is an incomplete earlier ID attempt and is ignored. IDs are regenerated.
- Tracker status vocabulary: Not Vulnerable / Vulnerable / Not Applicable.

## 2. Design principles

1. **Collect, then evaluate.** A per-service collector fetches and caches API data per account and region. Checks are pure functions over that data, so they are unit-testable with moto/fixtures and do not hammer the API.
2. **One check, one module, one contract.** Every check returns all resources evaluated plus the vulnerable subset.
3. **Metadata lives in a catalog, not in code.** `data/checks_catalog.csv` is generated from the Excel and holds ID, service, title, rating rows, remarks, automation level, report flag, `cis_reference`.
4. **Failures never look like passes.** AccessDenied or a service not enabled yields `ERROR` or `NOT_APPLICABLE`, never an empty "clean" result.
5. **Checks self-register.** New service = new folder. No central file to edit.
6. **Overlaps have one owner.** Other services reference the owner via `shared/` or a thin reference check.
7. **Frozen pattern first.** EC2 and IAM are built fully, trial-run on a real account, then the pattern is frozen before the other 41 services.

## 3. Decisions

| Area | Decision |
|---|---|
| Output | One folder per check: `all_resources` and `vulnerable_resources`, each as JSON and CSV. |
| JSON | Full detail, nested fields allowed, plus the check's rating options. |
| CSV | Flat. Resource names plus context columns (see 5). Nested data stays in JSON only. |
| Accounts | Named profiles by default. Assume-role (ExternalID, MFA) supported but optional. |
| Regions | Explicit region list by default. `all enabled regions` supported. |
| Global services | Declared `scope = global`. Run once. CLI rejects a region parameter for them. Internal API endpoint region comes from `global_home_region`. |
| S3 | Global listing, regional per bucket. Module resolves each bucket's region internally. |
| Severity | See 4. |
| Manual checks | Status `MANUAL_REVIEW` with collected evidence attached. |
| DO NOT REPORT | Runs, output flagged `report: false`. |
| IDs | Generated from sheet order (`EC2-01`...). Stored in the catalog. Never renumbered or reused. |
| CIS | `cis_reference` field, left blank for now. To be filled later from the official CIS AWS Foundations Benchmark PDF (v6.0.0 appears to be the latest, unconfirmed). Never filled from memory. |
| Tooling | Python 3.12, pip + `pyproject.toml`, pytest, moto, ruff, mypy. |
| Repo hygiene | `.gitignore` for `output/` and real configs. Pre-commit blocks AWS keys and account IDs. |

## 4. Severity handling

- Check with a single rating (or all rating rows identical): that severity is applied.
- Check whose rating rows differ by context: severity is set to `TBD`. The JSON includes `rating_options` (condition, impact, likelihood, severity per row) so the reviewer picks the applicable one.
- Improvement to revisit later: a per-client context file that selects the row automatically.

## 5. Output layout

```
output/<client>/<timestamp>/
  summary.json
  summary.csv
  ec2/imdsv2_not_enabled/
    all_resources.json      all_resources.csv
    vulnerable_resources.json   vulnerable_resources.csv
```

CSV columns (same for both CSVs):
`check_id, check_title, service, resource_type, resource_name, resource_id, resource_arn, account_id, region, status, severity, reason`

Statuses: check level `VULNERABLE | NOT_VULNERABLE | NOT_APPLICABLE | MANUAL_REVIEW | ERROR`. Resource level: compliant yes/no.

## 6. Repository structure

```
aws-ccr/
├── CLAUDE.md
├── README.md
├── pyproject.toml
├── .gitignore
├── .pre-commit-config.yaml
├── config/
│   ├── settings.example.yaml     # targets: profile | role_arn+external_id+mfa; regions; global_home_region
│   └── checks.yaml               # enable/disable, severity overrides
├── data/
│   ├── source/                   # the tracker Excel (never modified)
│   └── checks_catalog.csv
├── docs/
│   ├── PLAN.md
│   ├── PHASE_1.md
│   └── CATALOG_REVIEW.md         # generated in Phase 1
├── iam-policy/readonly-audit-policy.json
├── scripts/
│   ├── build_catalog.py          # Excel -> catalog
│   └── new_check.py              # scaffold check + test + catalog row
├── src/awsccr/
│   ├── cli.py
│   ├── core/  models.py base_check.py registry.py session.py runner.py aws_helpers.py
│   ├── services/<service>/
│   │   ├── collector.py
│   │   └── checks/<check_name>.py
│   ├── shared/                   # logic reused by overlapping checks
│   ├── rating/
│   └── reporting/  json_writer.py csv_writer.py excel_tracker.py
├── tests/
└── output/                       # gitignored
```

## 7. Check contract (sketch)

```python
class Imdsv2NotEnabled(Check):
    id = "EC2-04"                      # metadata pulled from catalog by id
    def run(self, ctx: CheckContext) -> CheckResult:
        instances = ctx.collector.instances()
        ...
        return CheckResult(all_resources=[...], vulnerable_resources=[...])
```

## 8. Excel tracker reporter

- Never modifies the master workbook. Always writes a new copy first. Changes to the real master only after the user has reviewed the copy.
- Adds two columns to the Test Cases sheet: **Status** (Vulnerable / Not Vulnerable / Not Applicable) and **Affected Resources**.
- For controls with several condition rows, both values go on the control's first row (the row with the S. No. and test case).

## 9. IAM audit policy

Generated from the API calls the code actually makes, so it stays least-privilege as services are added. Starting reference: AWS-managed SecurityAudit and ViewOnlyAccess, then trimmed or extended.

## 10. Build phases

1. **Scaffold and catalog**: repo, tooling, `.gitignore`, pre-commit, catalog of 174 IDs. Ends at a review gate. (`docs/PHASE_1.md`)
2. **Core**: models, base check, registry, session, runner, writers, rating, CLI.
3. **EC2**: 11 checks plus tests.
4. **IAM**: 17 checks plus tests. The CloudTrail-logging check is owned by the CloudTrail module and referenced from IAM.
5. **Trial run on a real account** together with the user. Fix issues, freeze the pattern, write "how to add a service".
6. **Excel reporter and generated IAM policy.**
7. **Remaining 41 services**, built in parallel, one per service.

Each phase gets its own `docs/PHASE_N.md` when it starts. Phases end at a review gate.

## 11. Open items

None blocking. CIS references to be added later when the official PDF is available.
