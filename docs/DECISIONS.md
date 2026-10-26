# Decisions log

Judgment calls made during the autonomous build. Review in one batch at the end.

### D-001 Python 3.12 provisioned repo-locally via uv
- Context: Python 3.12 was not installed on the host (only 3.13 / 3.14). The plan requires 3.12. User asked for the interpreter and libraries to live inside the project to avoid global conflicts.
- Options considered: apt package (system-wide, not in Kali repos); pyenv/uv in the home directory; uv bootstrapped inside the repo.
- Chosen: a bootstrap venv at `.tools/bootstrap` (built from system 3.13) holds `uv`; `uv python install 3.12` with `UV_PYTHON_INSTALL_DIR=.tools/python` and `UV_CACHE_DIR=.tools/uv-cache`; `.venv` created from that interpreter (CPython 3.12.15). The `~/.local/bin/python3.12` shim uv created was removed so nothing global remains. `.tools/` is gitignored.
- How to change it: delete `.tools/` and `.venv/`, recreate `.venv` from any Python 3.12 (`python3.12 -m venv .venv && .venv/bin/pip install -e ".[dev]"`).
- Affects: tooling only.

### D-002 Tracker service names and prefixes
- Context: tracker service names differ from the runbook prefixes (e.g. "AWS Lambda", "ELBv2 only", "Amazon MQ").
- Options considered: normalise the service name in the catalog; keep it verbatim.
- Chosen: `service` column keeps the tracker value verbatim (including "ELBv2 only"); `service_prefix` uses the runbook prefix. The output folder slug is the lowercase prefix (`elbv2`, `lambda`, ...). An unknown tracker service is a build error so a new service can never get an ad-hoc prefix.
- How to change it: `SERVICE_PREFIX` in `scripts/build_catalog.py`.
- Affects: all IDs; reporting folder names.

### D-003 Severity derivation compares the Severity column only
- Context: "identical ratings across all rows" could mean identical impact/likelihood/severity or identical severity.
- Options considered: compare all three; compare severity only.
- Chosen: severity only, because severity is the reported value (e.g. IAM-08 rows differ in impact but are both Low, so Low is applied). If every row has no severity (ELB-02 has no ratings at all) the severity is `TBD`. Rating rows are always kept in full as `rating_options`.
- How to change it: `derive_severity` in `scripts/build_catalog.py`.
- Affects: 128 applied, 46 TBD (see `docs/CATALOG_REVIEW.md`).

### D-004 Service default scope
- Context: runbook names IAM, CloudFront, Route 53 and S3 as global.
- Chosen: those four are `global`; every other service is `regional`. S3 is global with per-bucket region resolution inside the S3 module.
- How to change it: `GLOBAL_SERVICES` in `scripts/build_catalog.py`, then rebuild the catalog.
- Affects: scope column.

### D-005 WAF scope: regional plus one CloudFront-scope pass
- Context: WAFv2 has REGIONAL web ACLs (per region) and CLOUDFRONT web ACLs (global, served from us-east-1).
- Options considered: two catalog rows per WAF check (would invent IDs); mark WAF global (misses regional ACLs); regional plus an extra pass.
- Chosen: WAF checks are `regional` in the catalog. The check class sets `global_pass = True`; the runner schedules one additional task per account with `region=None`, in which the WAF collector queries `Scope=CLOUDFRONT` in us-east-1. Regional tasks query `Scope=REGIONAL`. Results merge into the one check output.
- How to change it: `global_pass` on the check class; runner planning in `core/runner.py`.
- Affects: WAF-01, WAF-02 and the WAF overlap members (APIGW-01, CF-02).

### D-006 Per-check scope overrides
- Context: some checks do not follow their service default.
- Chosen:
  - IAM-11 IAM Access Analyzer Disabled: `regional` (analyzers are per region; runbook example).
  - IAM-17 Cloudtrail Logging is disabled: `regional`, because it is owned by CT-04 (CloudTrail is regional and trail status is per region).
  - CT-02 Global Services Logging Disabled and CT-03 Global Services logging duplicated: `global`. These are account-wide properties; `describe_trails(includeShadowTrails=True)` from the home region sees every trail.
- How to change it: `SCOPE_OVERRIDES` in `scripts/build_catalog.py`.
- Affects: IAM-11, IAM-17, CT-02, CT-03.

### D-007 Automation classification from Remarks
- Context: automation must come from reading every Remarks cell.
- Options considered: keyword only; manual table only; keyword plus explicit overrides.
- Chosen: any remark containing "manual" makes the check `partial` (all six runbook-expected rows: EC2-05, RDS-07, RDS-10, LAMBDA-02, LAMBDA-06, LAMBDA-07). `partial` rather than `manual` because the API supplies usable evidence for each; partial checks report VULNERABLE when detected, otherwise MANUAL_REVIEW. Explicit overrides (conservative, they replace NOT_VULNERABLE with MANUAL_REVIEW): IAM-10 (remark requires confirming who can modify trust policies), APIGW-04 (condition "This depends on context"), CF-07 (only relevant if the app uses POST), ASG-01 (same scan as EC2-05). Every other remark was read and judged to be context, a reference link, or detection guidance the API can satisfy; the full list with reasons is in `docs/CATALOG_REVIEW.md` "Remarks reviewed and left automated". No check is fully `manual`.
- How to change it: `AUTOMATION_OVERRIDES` / `MANUAL_KEYWORDS` in `scripts/build_catalog.py`.
- Affects: EC2-05, IAM-10, RDS-07, RDS-10, LAMBDA-02, LAMBDA-06, LAMBDA-07, APIGW-04, CF-07, ASG-01.

### D-008 Overlap groups and owners
- Context: runbook 1.4 names five groups; reading the sheet found more that share the same evaluation.
- Chosen (owner <- members):
  - EC2-08 <- EC2-09, RDS-02, EKS-02, ELB-02, REDSHIFT-03 (security-group exposure, `shared/security_groups.py`).
  - CT-04 <- IAM-17 (CloudTrail logging, `shared/cloudtrail.py`).
  - WAF-01 <- APIGW-01, CF-02 (WAF not in use, `shared/waf.py`).
  - REDSHIFT-02 <- EMR-01 (public cluster exposure, `shared/public_exposure.py`).
  - RDS-09 <- EFS-02, DDB-02 (backup disabled, `shared/backup.py`).
  - Added beyond the runbook: S3-01 <- CT-09 (trail bucket public); S3-06 <- CT-06 (trail bucket MFA delete; the tracker condition says "Combine with S3 finding"); ELB-01 <- EB-01 (load balancer access logging); EC2-05 <- ASG-01 (user-data secret scan, `shared/user_data_secrets.py`); IAM-05 <- LAMBDA-02, EKS-05, CFN-01 (policy over-permissiveness evaluation, `shared/iam_policy.py`).
  - Not grouped: resource-policy exposure checks (KMS-02, SNS-02/03, SQS-02, ECR-01, LAMBDA-06/07, CW-04, VPC-06, SES-02) share a policy-analysis helper but evaluate different resources, so they get no `owner_check_id`. Same for the "Version Upgrade Disabled" titles (different APIs).
- How to change it: `OVERLAP_GROUPS` in `scripts/build_catalog.py`.
- Affects: listed IDs.

### D-009 CT-05 report=false applies to the whole check
- Context: "DO NOT REPORT" is on one condition row of CT-05 ("External logging service present"), not on the first condition ("No external logging service used", Medium).
- Options considered: report=false for the whole check (runbook expectation); keep report=true.
- Chosen: report=false, as the runbook expects. The check still runs and its output is complete; it is only flagged `report: false`. The reviewer should confirm whether the Medium row should be reported for clients with no external logging.
- How to change it: `DO_NOT_REPORT_KEYWORD` handling in `derive_report`.
- Affects: CT-05.

### D-010 Password-policy remark sits on the wrong row
- Context: "Strong policy - 14 chars min, mix of uppercase, lowercase, numbers, symbols, 90 days rotation" is on row 41 (IAM-08 IAM Access Keys Not Rotated), directly below IAM-07 Weak password policy Configured.
- Chosen: catalog keeps the remark where the tracker has it (titles and remarks are never edited). IAM-07 uses these values as its requirement (`thresholds.password_policy` in `config/checks.yaml`). "90 days rotation" also confirms the 90-day key-rotation threshold for IAM-08.
- How to change it: `config/checks.yaml` thresholds.
- Affects: IAM-07, IAM-08.

### D-011 CT-09 remark mismatch
- Context: "CloudTrail bucket publicly accessible" carries the remark "Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket."
- Chosen (conservative, flag more): CT-09 flags a trail bucket that is public (owner S3-01 logic) or has server access logging disabled, each with its own reason.
- How to change it: CT-09 check module (Phase 7).
- Affects: CT-09.

### D-012 Excel row for controls whose S. No. is on a different row
- Context: in 21 controls (SNS, SQS, Glue, DynamoDB, Redshift, EFS, SageMaker, EMR, Workspaces, Kinesis, WAF, Neptune...) the S. No. sits on the row below the Test Case, and 12 test cases have no S. No. on their own row. CLAUDE.md says "the row with the S. No. and test case".
- Chosen: Status and Affected Resources go on the Test Case row (`source_row`), as the runbook specifies; the S. No. is not used to locate rows.
- How to change it: `reporting/excel_tracker.py`.
- Affects: Excel reporter.

### D-013 module_name slugs and title preservation
- Context: module names must be unique snake_case slugs; tracker titles have typos and trailing spaces.
- Chosen: slug = lowercase, runs of non-alphanumerics to `_`, trimmed; `_2`, `_3` suffix on collision within a service (none occurred); a leading digit gets `c_`. Titles are stored byte-exact, including trailing spaces ("Parameter encryption ", "Database Encryption "), and catalog matching uses the exact (service, title). Fixing a title in the tracker therefore retires the old ID and issues a new one (consistent with "never reuse").
- How to change it: `slugify` in `scripts/build_catalog.py`.
- Affects: all module names.

### D-014 Pre-commit hooks run from the venv; fake ID also allowed in CLAUDE.md
- Context: pre-commit normally downloads hook repos; CLAUDE.md itself contains `123456789012` as the documented fake ID.
- Chosen: all hooks are `repo: local`, `language: system`, running `.venv` binaries (no downloads, versions pinned by the venv). The account-ID hook allows the fake `123456789012` under `tests/` and in Markdown docs (`CLAUDE.md`, `docs/*.md`) only, because CLAUDE.md, RUNBOOK.md and this log name it as the placeholder; every other 12-digit number is blocked everywhere. Example configs use `<ACCOUNT_ID>` placeholders. `detect-secrets` uses `.secrets.baseline` (empty at creation).
- How to change it: `.pre-commit-config.yaml`, `scripts/check_no_aws_identifiers.py`.
- Affects: repo hygiene.

### D-015 Ruff does not format Markdown
- Context: `ruff format .` (0.17) reformatted the Python snippet inside `docs/PLAN.md`. The change was reverted.
- Chosen: `*.md` added to ruff `extend-exclude` so approved docs are never rewritten by tooling.
- How to change it: `pyproject.toml` `[tool.ruff]`.
- Affects: tooling.

### D-016 Default thresholds and port lists
- Context: runbook defaults plus tracker remarks.
- Chosen (`config/checks.yaml`): access key and SSH key age 90 days; unused credentials 90 days; root usage 90 days (from the IAM-01 title); more than 1 admin identity is vulnerable; password policy minimum length 14 with upper, lower, numbers, symbols and 90-day max age (D-010); admin ports 22, 3389; service ports 21, 23, 25, 135, 139, 445, 1433, 1521, 2049, 3306, 5432, 6379, 9200, 27017.
- How to change it: `config/checks.yaml` `thresholds`.
- Affects: EC2-08, EC2-09, IAM-01, IAM-06, IAM-07, IAM-08, IAM-09, IAM-12, IAM-13.

### D-017 Read-only enforcement in the call wrapper
- Context: checks must never call a mutating API, and evidence must never contain secrets.
- Chosen: `core/aws_helpers.py` refuses, before sending, any operation whose API name does not start with Describe/Get/List/Lookup/Search (explicit exceptions: GenerateCredentialReport, AssumeRole, HeadBucket). It also refuses read operations that return secret values or customer data (GetSecretValue, GetObject, SSM GetParameter*, GetPasswordData, GetConsoleOutput, DynamoDB GetItem/Scan/BatchGetItem, GetLogEvents, Lambda GetFunction and others in `DATA_ACCESS_DENYLIST`). Operation names are verified against the installed botocore model at call time.
- How to change it: `READ_ONLY_PREFIXES`, `READ_ONLY_EXCEPTIONS`, `DATA_ACCESS_DENYLIST`.
- Affects: every collector.

### D-018 Explicit region list is validated against enabled regions
- Context: a configured region may not be enabled for an account.
- Options considered: run it and let every call fail (many ERROR results); skip it silently; skip it and report it.
- Chosen: `describe_regions(AllRegions=True)` decides which regions are enabled (`opt-in-not-required` or `opted-in`). Requested regions that are not enabled are skipped, printed as a note, and recorded per account as `skipped_regions` in every JSON output. `all` means every enabled region.
- How to change it: `AccountSession.resolve_regions`.
- Affects: runner, output run info.

### D-019 Failure handling
- Chosen: any `AwsCallError` that escapes a check makes that task `ERROR` with a typed error (AccessDenied, CredentialError, ServiceNotEnabled, Throttled after botocore adaptive retries, NotFound, or AwsCallError), operation name and a short message. Any other exception makes the task `ERROR` with type `CheckException` and a message passed through the secret scrubber and truncated to 200 characters. A check may return `NOT_APPLICABLE` only explicitly, with a note saying why (for example, the service is genuinely not available in that region). Collectors cache failures as well as successes, so a denied call is not repeated by every check.
- How to change it: `core/runner.py run_task`, `core/collector.py memo`.
- Affects: all checks.

### D-020 CSV conventions
- Context: CLAUDE.md fixes the CSV columns but not the values.
- Chosen: resource `status` is `VULNERABLE` or `NOT_VULNERABLE` (resource-level compliance); `severity` is the check severity (or `TBD`); `region` is `global` for resources of global checks; cells starting with `= + - @` get a leading `'` to prevent spreadsheet formula injection (JSON keeps the raw value); newlines in cells become spaces. Rows sorted by account, region, resource type, ID, name.
- How to change it: `reporting/csv_writer.py`.
- Affects: all CSV output.

### D-021 Run output details
- Chosen: run folder `output/<client-slug>/<UTC yyyymmddThhmmssZ>/`; refuses to write into an existing non-empty run folder. `summary.csv` columns: check_id, check_title, service, status, severity, report, automation, resources_evaluated, resources_vulnerable, errors, status_reason, output_path. `summary.json` adds run info, status counts, disabled checks and full check metadata. Each check JSON has `check` (metadata including `rating_options`), `run`, `status`, `status_reason`, `report`, `counts`, `errors`, `notes`, `tasks` (per account/region status), `evidence` and `resources`. `vulnerable_resources.json` has the same shape with only non-compliant resources.
- How to change it: `reporting/output.py`, `reporting/json_writer.py`.
- Affects: output.

### D-022 Status aggregation edge cases
- Chosen: the runbook order is implemented exactly (vulnerable > error > non-automated > task MANUAL_REVIEW > no resources > clean). A `partial` check with no resources at all is `MANUAL_REVIEW`, not `NOT_APPLICABLE` (conservative). A check task can request `MANUAL_REVIEW` when it cannot decide. Selecting a regional check with no regions is a CLI error rather than a silent `NOT_APPLICABLE`.
- How to change it: `core/status.py`.
- Affects: all checks.

### D-023 Severity output and overrides
- Chosen: `rating_options` is always written to the JSON (not only for TBD) so the reviewer always sees the tracker's context rows. `config/checks.yaml` `severity_overrides` can replace a catalog severity per check ID; the JSON then says `severity_source: override`.
- How to change it: `rating/severity.py`.
- Affects: all checks.

### D-024 Registry rules
- Chosen: exactly one concrete `Check` subclass per module under `services/<slug>/checks/`; the folder must equal the catalog service slug (lowercase prefix) and the file name the catalog `module_name`; retired IDs cannot register. The catalog path defaults to `data/checks_catalog.csv` in the repo (editable install), overridable with `AWSCCR_CATALOG`.
- How to change it: `core/registry.py`, `core/catalog.py`.
- Affects: all checks.

### D-025 Test isolation
- Chosen: an autouse fixture sets fake credentials, empty AWS config/credentials files, and unsets `AWS_PROFILE`, so no test can reach a real account. moto's default account `123456789012` is the only account ID in tests.
- How to change it: `tests/conftest.py`.
- Affects: tests.
