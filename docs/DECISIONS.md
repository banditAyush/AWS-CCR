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

### D-026 Evidence-only calls do not decide status
- Context: some calls only add context (snapshot/image block public access state, instance metadata defaults). Failing them must not hide a result, but must not read as clean either.
- Chosen: `CheckContext.add_evidence` records a failed evidence call as `{"unavailable": <error type>}` plus a note; it does not add an error, so the check status still comes from the deciding calls. Calls that decide the outcome always raise or record errors.
- How to change it: `core/base_check.py add_evidence`.
- Affects: EC2-01, EC2-03, EC2-04 (and any later evidence call).

### D-027 Security-group exposure definition (EC2-08 / EC2-09, shared owner)
- Chosen: an ingress rule is exposed when its source is `0.0.0.0/0` or `::/0` and it covers a listed port with protocol tcp, udp, or all (`-1`); port ranges are expanded (a 0-65535 rule matches every listed port). One resource per security group. Groups not attached to any network interface are still reported as vulnerable (they can be attached at any time), with "Not currently attached" in the reason. Details include the network interfaces and instances using the group and any public IPs on them, as context for the tracker's "public-facing vs private" rating rows. Limitation: rules that reference managed prefix lists are not resolved (a prefix list containing 0.0.0.0/0 would be missed); noted for Phase 5.
- How to change it: `shared/security_groups.py`, `config/checks.yaml` port lists.
- Affects: EC2-08, EC2-09, and later RDS-02, EKS-02, ELB-02, REDSHIFT-03.

### D-028 EC2-07 "Default unchanged Sec Group in Use"
- Context: "unchanged" alone would miss a default group modified to be more permissive.
- Chosen (conservative): vulnerable when the default group is attached to at least one network interface (any type, not only instances) and still has any ingress or egress rule. `unchanged_from_default` (exactly the AWS default self-referencing ingress plus all-traffic egress) is recorded in details and the reason. A default group with all rules removed is compliant even if in use; an unused default group is compliant.
- How to change it: EC2-07 module.
- Affects: EC2-07.

### D-029 EC2 per-resource conventions
- EC2-01: a snapshot is public when `createVolumePermission` includes group `all`; snapshots shared with specific accounts are compliant but listed in details. Reported even when account-level snapshot block public access is on (the reason says so).
- EC2-02: the region's EBS encryption-by-default setting is a resource of type `ebs-encryption-by-default`; unencrypted volumes are separate resources. Either makes the check vulnerable, each with its own reason.
- EC2-03: AMI `encrypted` means every EBS mapping is encrypted.
- EC2-04: vulnerable whenever `HttpTokens != required`, including when the metadata endpoint is disabled (the reason says so). Only non-terminated instances.
- EC2-05: user data is base64-decoded, gzip-decompressed and split into MIME parts before scanning; only finding type, line location and masked preview are stored.
- EC2-06: a key pair counts as used only by non-terminated instances; launch templates and ASGs are not inspected (note in output).
- EC2-10: spot and Auto Scaling instances without protection are still reported, with that fact in the reason.
- EC2-11: one resource per AMI in use (instance IDs in details). Verified = owned by the account, or owner alias `amazon` / `aws-marketplace`. Third-party publishers without those aliases (e.g. vendor AMIs) are reported for review. AMIs that can no longer be described are unverified.
- Snapshots and AMIs are re-filtered client-side to `OwnerId == account` (moto ignores the `self` filter; harmless on AWS).
- How to change it: the respective modules under `services/ec2/checks/`.
- Affects: EC2-01..EC2-11.

### D-030 "Overly permissive" policy definition (IAM-05 owner; reused by LAMBDA-02, EKS-05, CFN-01)
- Context: the runbook suggests Action `*` or `service:*` with Resource `*`.
- Chosen (conservative): an Allow statement is permissive when it applies to all resources (`Resource: "*"` or any `NotResource`) and grants `*`/`*:*` (full_admin), `service:*` (service_wildcard), or uses `NotAction` (not_action). Conditions do not exempt a statement; `has_condition` is recorded. IAM-05 includes group-inherited inline and managed policies ("for IAM User" covers effective permissions). Managed policy documents come from `GetAccountAuthorizationDetails` (default version); a document that cannot be read is listed as `unreadable_managed_policies`.
- How to change it: `shared/iam_policy.py permissive_findings`.
- Affects: IAM-05, IAM-06, and the overlap members.

### D-031 CloudTrail logging coverage (CT-04 owner; IAM-17 member)
- Chosen: per region, one `cloudtrail-region-coverage` resource is compliant when at least one trail applying to the region (homed there or multi-region) is logging and records management events (basic selector `IncludeManagementEvents` or advanced selector `eventCategory = Management`). Each trail homed in the region is also a resource, vulnerable if logging is stopped or management events are off. Multi-region trails are reported once, in their home region. Per-trail calls (`GetTrailStatus`, `GetEventSelectors`) go to the trail's home region. If a trail's status cannot be read, the region is reported uncovered and the error is kept (conservative).
- How to change it: `shared/cloudtrail.py`, `shared/cloudtrail_check.py`.
- Affects: IAM-17, later CT-04.

### D-032 Access key IDs are masked in output
- Context: access key IDs are identifiers, not secrets, but the repo treats AKIA strings as sensitive (pre-commit) and output may be shared.
- Chosen: IAM-08 and IAM-13 resources use `<user>/****<last 4>` as ID and name; the full key ID never reaches output.
- How to change it: `services/iam/common.py mask_key_id`.
- Affects: IAM-08, IAM-13.

### D-033 Empty CloudTrail event selectors mean the default
- Context: moto returns empty `EventSelectors` and `AdvancedEventSelectors`; real CloudTrail always returns at least the default selector and cannot store an empty list.
- Chosen: when both lists are empty, management events are treated as recorded (the AWS default). Any explicit selector set is evaluated as returned.
- How to change it: `shared/cloudtrail.py records_management_events`.
- Affects: IAM-17, CT checks.

### D-034 IAM check definitions
- IAM-01: root usage = credential report `password_last_used` or either key's `last_used_date` within `root_usage_days` (90). No `<root_account>` row is a `MissingData` error, never clean.
- IAM-02: vulnerable when root has no MFA, or only a virtual MFA device (tracker: hardware absent; report as "No MFA for Root Account"); `mfa_type` records none / virtual / hardware_or_security_key. A root device is a virtual device whose user ARN ends `:root` or serial ends `root-account-mfa-device`.
- IAM-03: decided by `AccountAccessKeysPresent`; credential-report key usage is evidence only.
- IAM-04: console users (`password_enabled`) without MFA in the report are confirmed with live `ListMFADevices` (the report can be 4 hours old). If the live call fails the user stays vulnerable and the error is recorded.
- IAM-06: admin = AdministratorAccess attached or any policy allowing `*` on `*`. Counted identities: users (including admin inherited from groups) and roles; service-linked roles excluded; admin groups listed as evidence. More than `max_admin_identities` (1) makes every admin identity vulnerable.
- IAM-07: requirement from the tracker remark (D-010); `ExpirePasswords` must be on with `MaxPasswordAge` <= 90. No policy is vulnerable.
- IAM-08 / IAM-12: active keys older than 90 days (`CreateDate` / `UploadDate`); unknown dates are vulnerable.
- IAM-09: password or active key not used within 90 days, or never used, regardless of user age (runbook wording).
- IAM-10: a role is cross-account when an Allow trust statement for `sts:AssumeRole` (or `sts:*`/`*`) names an AWS principal in another account or `*`. Protected when the statement has `sts:ExternalId` or `aws:MultiFactorAuthPresent`/`aws:MultiFactorAuthAge` under any operator. Service-linked roles skipped. Identities allowed `iam:UpdateAssumeRolePolicy` are attached as evidence (partial check, D-007).
- IAM-11: requires an ACTIVE analyzer of type ACCOUNT or ORGANIZATION in the region; unused-access or internal-access analyzers alone do not count.
- IAM-13: any active key not used within 90 days or never used is vulnerable, regardless of how many keys the user has (count recorded for the rating condition).
- IAM-15: users, groups and roles; service-linked roles skipped; other AWS-created roles (e.g. SSO reserved roles) are included with their path.
- Test note: moto lacks the credential report root row and `ListAnalyzers`; those paths are tested with fixtures and a botocore Stubber.
- How to change it: modules under `services/iam/checks/`.
- Affects: IAM-01..IAM-17.

### D-035 Phase 5 trial run fixes
- Context: first real-account run (EC2 + IAM, one region, own test account; account ID kept out of tracked files). All 28 checks completed with no errors; redaction verified (user-data findings show only masked previews; no access key or password value in any output file).
- Fixes:
  - Progress log printed "done" for every task: it now prints the task's own aggregated status.
  - EC2-08/09: default groups appeared as `default` twice (one per VPC). Security groups are now named through `shared/security_groups.display_name`, which appends the VPC ID for groups named `default` (EC2-07 uses the same helper).
  - IAM-09/IAM-13: never-used credentials (still flagged, D-034) read "unused for over 90 days (last used never)", which was false for credentials created today. The reason now says "not used in the last 90 days (never used; created N days ago)". IAM-13 details include the key's `created` date.
  - IAM-10: evidence now records `roles_evaluated` (customer-managed roles checked) so a result with no cross-account roles shows what was examined.
  - New `awsccr whoami` command (read-only `sts:GetCallerIdentity`) for the account confirmation step.
- Observed and kept: EC2-03 reported the deliberately public AMI as not public because the account's image block public access state is `block-new-sharing` (AWS refused to share it); the state is recorded as evidence.
- Affects: EC2-07, EC2-08, EC2-09, IAM-09, IAM-10, IAM-13, CLI.

### D-036 Testbed comparison follow-ups (IAM-06 admin groups, EC2-02 volume names)
- Context: the user's testbed README expected an empty group with AdministratorAccess to be reported under IAM-06; unnamed root volumes in EC2-02 could not be tied to an instance from the output.
- Chosen (approved by the user):
  - IAM-06: every group granting admin is listed as an `iam-group` resource. An admin group with no members counts toward `max_admin_identities` (anyone added to it becomes admin). A group with members is not counted again because its members are already counted; it is listed with its members and is vulnerable only when the total exceeds the limit.
  - EC2-02: a volume with no Name tag is named `<volume-id> (<instance name>)` when attached; details include `attached_instances`. A failed instance lookup is a note, never an error.
- Verified against the live testbed: IAM-06 now reports 3 admin identities (two users and the empty admin group); EC2-02 names both unencrypted root volumes after their instances.
- How to change it: `services/iam/checks/multiple_iam_identities_with_admin_privileges.py`, `services/ec2/checks/ebs_volume_not_encrypted_default_ebs_encryption_is_disabled.py`.
- Affects: IAM-06, EC2-02.

### D-037 Excel tracker report
- Command: `awsccr report-excel --run <run dir> [--out PATH] [--force]`. The master is copied byte for byte to a temp file in the run directory, only the copy is edited, and it is atomically renamed to `AWS_Config_Review_<client>_<timestamp>.xlsx`. The master's SHA-256 is checked before and after; writing over the master is refused, as is overwriting an existing report without `--force`.
- Columns: `I` Status and `J` Affected Resources on the Test Cases sheet, styled like Remarks (header and every data row, so the table borders continue); widths 18 and 60; Affected Resources wraps. A list validation on the Status column offers the five labels.
- Status labels: Vulnerable, Not Vulnerable, Not Applicable (from the tracker's Overview vocabulary) plus two additions, **Manual Review** and **Error**. Checks not in the run stay blank.
- Values go on the catalog `source_row` (the test-case row, D-012), never on condition rows.
- Affected Resources: vulnerable resource names, one per line, de-duplicated. When the run spans several accounts the account is appended, when it spans several regions the region is appended (`name [account/region]`). Cells are truncated to Excel's 32,767-character limit with "+N more, see CSV". Values are always stored as text, so a resource name starting with `=` is never a formula.
- `report = false` checks (DO NOT REPORT) still get their status; Affected Resources starts with the line "DO NOT REPORT (catalog report=false)".
- Unknown or retired check IDs in a run are warnings, not failures.
- Preservation verified (`verify_preserved`, run on every report): every original cell's value and style, merged cells, column widths outside I/J, row heights, data validations, conditional formatting and freeze panes on all three sheets are unchanged.
- openpyxl limits (logged per runbook): it does not carry over non-visual package parts: SharePoint `customXml` metadata, the printer-settings binary (page orientation is kept), and `xl/metadata`. Strings are written inline rather than in a shared-strings table; both are valid OOXML. The command lists dropped parts on every run. Not yet opened in Excel or LibreOffice here (neither installed); the user should open one report to confirm.
- Affects: reporting only.

### D-038 IAM audit policy generator
- Command: `awsccr gen-policy [--run DIR ...] [--out PATH] [--check]` writes `iam-policy/readonly-audit-policy.json` (one Allow statement, `Resource: "*"`).
- Operation source: a static AST scan of `src/awsccr` for literal operations passed to the call/paginate wrappers (including collector wrappers that forward a `method` parameter, such as CloudTrail's home-region call), plus optional operations recorded by real runs: every run now writes `operations.json` with the operations it invoked. A test guard in `tests/conftest.py` fails any service test that makes a call the static scan did not find, and a test fails if the committed policy is stale or any call site is unresolved.
- Mapping: `<signing name>:<OperationName>` from the installed botocore model (so `accessanalyzer` maps to `access-analyzer`), with `iam-policy/action_overrides.yaml` for prefix and action mismatches (`<boto3 service>:<Operation>` keys, list values). Known S3 mismatches are listed there, commented, for Phase 7. Overrides for operations the code no longer calls are reported as stale.
- Excluded from the policy: `sts:AssumeRole` (done with the operator's own credentials) and `sts:GetCallerIdentity` (needs no permission).
- Read-only enforcement: every action must start with Describe/Get/List/Lookup/Search, or be listed in `readonly_exceptions` (only `iam:GenerateCredentialReport`, which AWS's SecurityAudit also grants); actions in the data-access denylist (GetSecretValue, GetObject, ...) are violations. Any violation exits 1 and writes nothing.
- "Unmapped" means a call site whose operation cannot be determined statically; they are listed in the output (currently none).
- Size: a warning when the compact policy exceeds the 6,144-character managed-policy limit (currently 904 for 28 actions). Splitting is deferred until Phase 7 needs it.
- Affects: policy generation; `RunResult.operations`; run output gains `operations.json`.

### D-039 S3 "not configured" responses and bucket regions
- Context: S3 reports an unconfigured setting as an error (`NoSuchBucketPolicy`, `ServerSideEncryptionConfigurationNotFoundError`, `ObjectLockConfigurationNotFoundError`, `OwnershipControlsNotFoundError`, `NoSuchPublicAccessBlockConfiguration`). Some of these do not match the core `NotFound` classification.
- Chosen: the S3 collector turns exactly these codes into `None` ("not configured") for the optional settings; any other failure (AccessDenied, throttling) still raises and makes the bucket an error. The core classifier is unchanged.
- Bucket region: `BucketRegion` from ListBuckets when present, otherwise GetBucketLocation (`None` = us-east-1, `EU` = eu-west-1). Every per-bucket call goes to that region. Bucket resources carry their real region in the output although S3 checks are global.
- Account-level Block Public Access comes from S3 Control in the home region; unreadable counts as off and is recorded as an error.
- A minimal `services/kms/collector.py` (DescribeKey) was added now for S3-07; the KMS service will extend it.
- Affects: S3-01..S3-09, CT-06, CT-09.

### D-040 S3 check definitions
- Public (S3-01 owner, `shared/s3.py`): effective Block Public Access is account OR bucket per flag. Public ACL grants (AllUsers or AuthenticatedUsers) count unless ACLs are disabled (BucketOwnerEnforced) or IgnorePublicAcls is in effect. A public policy (AWS's GetBucketPolicyStatus) counts unless RestrictPublicBuckets is in effect.
- S3-01: vulnerable when public (condition "Block Public Access off, Public access allowed") and also when not public but Block Public Access is not fully on (condition "...but bucket ACLs prevent public access"), matching the tracker's two rating rows. `details.rating_condition` names the row. Account-level settings are evidence.
- S3-02: an AuthenticatedUsers ACL grant of any permission that is in effect.
- S3-03: no `LoggingEnabled`. `details.bucket_is_public` supports the rating choice (None if it could not be determined).
- S3-04: versioning not `Enabled` (Suspended or never enabled).
- S3-05 (remark: public write and ACL write): FULL_CONTROL, WRITE or WRITE_ACP to AllUsers/AuthenticatedUsers in effect, or a public policy statement (Principal `*`) allowing a write action (PutObject, DeleteObject, PutObjectAcl, PutBucketAcl, PutBucketPolicy, DeleteBucketPolicy, DeleteBucket; wildcards and NotAction count). The policy part applies only when AWS rates the policy public and RestrictPublicBuckets is off.
- S3-06: MFA Delete not `Enabled`; versioning state recorded for the rating condition.
- S3-07: compliant only with default encryption using a customer managed KMS key (DescribeKey `KeyManager = CUSTOMER`). SSE-S3 and the AWS managed key are vulnerable ("Encryption present, not using CMK"); no rule is "Default encryption is not enabled". If the key cannot be described the bucket is compliant-but-unverified and an error is recorded, so the check reads ERROR, never clean.
- S3-08: compliant only when the bucket policy has a Deny for Principal `*` on `s3:*` or `*` with `aws:SecureTransport` false under Bool or BoolIfExists. A TLS-version condition alone does not count.
- S3-09: Object Lock not `Enabled`.
- With no buckets every S3 check is NOT_APPLICABLE (account-level Block Public Access is evidence only; there is no bucket to be public).
- Trial: the user's account has no buckets; all nine checks returned NOT_APPLICABLE with no errors, and the account-level S3 Control call succeeded. Per-bucket calls are verified by moto only.
- Affects: S3-01..S3-09.

### D-041 RDS check definitions
- Scope: the RDS API also returns Neptune resources; they are excluded (NEPTUNE-* checks cover them). DocumentDB stays in (no catalog service of its own).
- Settings that live on the cluster are evaluated once per cluster plus once per standalone instance, never per cluster member: backups (RDS-09), log exports (RDS-13), IAM authentication (RDS-12). RDS-05 covers every RDS DB cluster (Aurora and Multi-AZ); RDS-06 covers standalone instances.
- RDS-02 (owner EC2-08, new `shared/sg_resource_check.py`, reused later by EKS-02, ELB-02, REDSHIFT-03): vulnerable when any attached security group has an ingress rule open to 0.0.0.0/0 or ::/0 on any port; a referenced group that cannot be found is vulnerable ("cannot be shown restricted").
- RDS-03: manual instance and cluster snapshots whose `restore` attribute contains `all`; condition encrypted / not encrypted. RDS-04: every instance and cluster snapshot, manual and automated.
- RDS-07 (partial): TLS from the parameter group (`rds.force_ssl=1` for PostgreSQL, Aurora PostgreSQL and SQL Server; `require_secure_transport` ON/1 for MySQL, MariaDB, Aurora MySQL; Aurora members use the cluster parameter group). A missing value counts as not enforced. Other engines (Oracle option groups, Db2) are compliant with `manual_verification_required`, so the check reads MANUAL_REVIEW.
- RDS-10 (partial): unencrypted is "No encryption present"; AWS managed key is "Encryption present, not using CMK" (KMS DescribeKey `KeyManager`); an unreadable key is an error. "Instance type does not support CMK encryption" is left to the reviewer.
- RDS-11 (owner of new `shared/network.py`): vulnerable when any subnet in the DB subnet group routes 0.0.0.0/0 or ::/0 to an internet gateway (explicit route table, else the VPC main table), because RDS may place the instance in any of them.
- RDS-12: only engines that support IAM authentication (MySQL, MariaDB, PostgreSQL and the Aurora variants); others are listed in a note.
- RDS-14: default ports per engine family (3306, 5432, 1521, 1433, 27017, 50000); `publicly_accessible` recorded for the rating condition.
- Partial checks with no resources read MANUAL_REVIEW (existing status order), not NOT_APPLICABLE.
- Trial: no RDS resources in the user's account in ap-south-1; no errors.
- Affects: RDS-01..RDS-14.

### D-042 Backup evaluation (shared/backups.py, owner RDS-09)
- RDS automated backups (retention > 0) include point-in-time recovery and are compliant. With retention 0 the resource is vulnerable; `rating_condition` is "Either backups or PITR enabled" when AWS Backup holds recovery points for it (ListProtectedResources), otherwise "No backups or PITR".
- If AWS Backup cannot be read the error is recorded (the check cannot read clean) and only native backups are used.
- EFS-02 and DDB-02 will use the same AWS Backup lookup and conditions with their own native settings (EFS backup policy, DynamoDB PITR).
- moto does not implement ListProtectedResources; tests stub it.
- Affects: RDS-09, EFS-02, DDB-02.

### D-043 VPC check definitions
- NACL evaluation (`services/vpc/nacl.py`): entries in ascending rule number per direction, first match wins, IPv4 and IPv6 evaluated separately.
- VPC-01 (custom NACLs only): vulnerable when an allow-all rule (all protocols, 0.0.0.0/0 or ::/0) is reached before any world-wide deny-all, inbound or outbound. The security-group rating condition is left to the reviewer (note).
- VPC-02: per VPC, an ACTIVE flow log whose resource is the VPC itself; subnet- or ENI-level flow logs do not count. The "external logging service" condition is noted for the reviewer.
- VPC-03 (Trend Micro "least access"): a peering connection is over-permissive when any route table in the region routes the peer VPC's whole CIDR (or wider) through it. Connections with no routes are compliant with the status in the reason.
- VPC-04 (custom NACLs only): a deny rule is ineffective when a lower-numbered allow rule matches all of its traffic (same direction, protocol, covering port range and CIDR).
- VPC-05 (all NACLs, default and custom): for each admin port (`thresholds.admin_ports`, default 22 and 3389), the first world-wide rule matching TCP on that port decides; narrower earlier rules only restrict part of the internet. Per the remark, outbound is evaluated too, and either direction open makes the NACL vulnerable. Default NACLs therefore flag in every untouched VPC.
- VPC-06: an endpoint policy statement allowing Principal `*` with no Condition is exposed (the AWS default full-access policy included); principals in another account are flagged as cross-account (remark). Endpoint types without a policy are compliant.
- VPC-07: a default NACL associated with at least one subnet whose entries are still only the AWS defaults (100/101 allow all, 32767/32768 deny all).
- NACLs/ACL resources unassociated with any subnet are still evaluated; the reason says they are not associated. Untagged NACLs are named `<acl-id> (default, <vpc-id>)`.
- `principal_account` moved from the IAM-10 module to `shared/iam_policy.py` for reuse.
- Trial (ap-south-1): both default NACLs vulnerable for VPC-05 and VPC-07, both VPCs lack flow logs; no custom NACLs, peering or endpoints. A `ccr-test-vpc` from the testbed still exists in the account.
- Affects: VPC-01..VPC-07.

### D-044 CloudTrail check definitions and scope
- Per-trail checks (CT-01, CT-05, CT-06, CT-07, CT-08, CT-09, CT-10) override the catalog's regional scope to global: every trail in the account is listed once with ListTrails (all regions) and described in its home region. Regional tasks would repeat multi-region trails in every region and would miss trails homed outside the selected regions. Resources carry the trail's home region. Proposed catalog change for the user: mark these global (`scripts/build_catalog.py SCOPE_OVERRIDES`).
- CT-04 stays regional and uses `shared/cloudtrail_check.py` (also IAM-17): the region is vulnerable when no trail applying to it logs management events; each trail homed in the region that is stopped or records no management events is also listed as vulnerable.
- CT-02 (global): compliant when at least one trail with IncludeGlobalServiceEvents is logging and records management events. CT-03 (global): vulnerable when two or more logging trails include global service events (remark).
- CT-05 (report=false) runs and is flagged; vulnerable when the trail has no CloudWatch Logs log group.
- CT-06 / CT-09 use the trail's S3 bucket with the S3 owners (S3-06 MFA Delete; S3-01 verdict, so Block Public Access not fully on is vulnerable too). Per the CT-09 remark, missing server access logging on the trail bucket is also vulnerable. A bucket not in this account (central logging) cannot be evaluated: the trail is recorded as an error (`BucketNotInAccount`), never compliant.
- CT-07: no KMS key means SSE-S3 only ("Encryption present, not using CMK"); CloudTrail accepts only customer managed keys, so any configured key is compliant.
- CT-08: data events from basic `DataResources` or advanced selectors with `eventCategory = Data`. CT-10: management events per trail with the CT-04 selector reading; write-only is compliant, recorded in details.
- moto: ListTrails is region-scoped (real AWS lists all regions), so tests keep trails in the home region.
- Trial: no trails in the user's account; CT-02 and CT-04 (ap-south-1) vulnerable, per-trail checks NOT_APPLICABLE, no errors.
- Affects: CT-01..CT-10.

### D-045 Lambda and EKS check definitions
- Core: `CatalogEntry.service_slug` appends `_` when the prefix is a Python keyword, so Lambda lives in `services/lambda_/` and its output folder is `lambda_/`. No other slug changes.
- Role permissions (`shared/iam_role_check.py`, owner IAM-05; LAMBDA-02, EKS-05, later CFN-01): a role is vulnerable when it is an administrator or has any IAM-05 permissive statement (service wildcard or NotAction on all resources). The IAM data comes from one home-region collector shared by all regional tasks. A role that is not in the account is an error.
- LAMBDA-01: any function URL is a finding; `rating_condition` is "Auth type is set to 'none'" for NONE, otherwise the IAM row.
- LAMBDA-03: functions without a code signing configuration; container-image functions skipped (not supported).
- LAMBDA-04 (in transit, Trend Micro "encryption helpers"): every environment variable value must be KMS ciphertext (base64 with a KMS blob header). Values are tested in memory only; output carries variable names, never values. Any plaintext variable is vulnerable.
- LAMBDA-05 (at rest): variables always encrypted; without `KMSKeyArn` it is the AWS managed key ("Encryption present, not using CMK"). Functions without variables are compliant.
- LAMBDA-06 (partial): resource policy statement allowing Principal `*` without a condition; conditional public statements are listed for review.
- LAMBDA-07 (partial): AWS principals in another account, or `aws:SourceAccount` naming another account. Bare account-ID principals are accepted as well as `{"AWS": arn}`.
- LAMBDA-08: runtime deprecated, or deprecating within `thresholds.runtime_deprecation_days` (180, "next few months"). Dates live in `services/lambda_/runtimes.py` from the AWS runtimes page; runtimes not in the table are treated as supported. The table must be checked against AWS before client runs.
- EKS-01: public endpoint (unset counts as public, the AWS default); open to 0.0.0.0/0 is "No access restrictions", otherwise the IAM/RBAC row. EKS-02: cluster security group and additional groups via `shared/sg_resource_check.py`. EKS-03: DescribeClusterVersions `versionStatus` other than STANDARD_SUPPORT is outdated. EKS-04: all five control-plane log types (api, audit, authenticator, controllerManager, scheduler) must be enabled. EKS-05: managed node group roles (Fargate profiles not covered). EKS-06: `encryptionConfig` covering `secrets` with a KMS key.
- moto gaps: ListFunctionUrlConfigs, DescribeClusterVersions (stubbed); GetFunctionCodeSigningConfig has no attach (stubbed for the compliant case).
- Trial: no functions or clusters in ap-south-1; no errors.
- Affects: LAMBDA-01..08, EKS-01..06, IAM-05 overlap members.

### D-046 ELB / ELBv2 check definitions and parallel tests
- One collector (`services/elb/collector.py`) reads Classic (`elb`) and v2 (`elbv2`) load balancers and normalises them; ELBv2 checks import it. Classic ARNs are built as `arn:<partition>:elasticloadbalancing:<region>:<account>:loadbalancer/<name>`.
- ELB-01 (owner, `shared/elb_logging.py`, reused by EB-01): Classic `AccessLog.Enabled`, v2 `access_logs.s3.enabled`; Gateway LBs skipped (no access logs).
- ELB-02 (owner EC2-08): every security group on Classic and Application LBs (and NLBs that have groups) via `shared/sg_resource_check.py`. Internet-facing LBs are expected to accept public traffic on their listener ports; the scheme is recorded and a note asks the reviewer to judge (tracker severity is blank, TBD).
- ELB-03: SSLv2/SSLv3/TLSv1/TLSv1.1 allowed by a TLS listener, from the ALB/NLB security policy (DescribeSSLPolicies) or the Classic listener policy attributes. LBs without an HTTPS/TLS listener are not evaluated (an HTTP-only listener is not an SSL-protocol finding).
- ELBV2-01: `deletion_protection.enabled` on v2 LBs (Classic has no such setting). ELBV2-02: `routing.http.drop_invalid_header_fields.enabled` on Application LBs.
- Tests: `pytest-xdist` added to the dev dependencies; the full suite runs with `pytest -n auto` (it had grown past 10 minutes serially).
- Trial: no load balancers in ap-south-1; no errors.
- Affects: ELB-01..03, ELBV2-01..02, EB-01.

### D-047 WAF check definitions and API Gateway permissions
- WAF-01 (owner, `shared/waf.py`; APIGW-01 and CF-02 reuse it) has a global pass: regional tasks cover Application Load Balancers (GetWebACLForResource) and API Gateway REST stages (`webAclArn` on the stage); the global task covers CloudFront distributions (`WebACLId`). Each unprotected resource is vulnerable with `rating_condition` "Public endpoint" (internet-facing ALB, non-PRIVATE API, every distribution) or "Private endpoint".
- Not covered: AppSync, Cognito user pools, App Runner, Verified Access (logged as a limitation). WAF Classic (end of life) is not read.
- WAF-02 (global pass): REGIONAL web ACLs per region and CLOUDFRONT web ACLs (us-east-1) without a logging configuration.
- `WAFNonexistentItemException` means "none" (no web ACL / no logging), not an error; other failures are errors.
- Minimal API Gateway (`services/apigw`) and CloudFront (`services/cf`) collectors were added now; those services extend them.
- IAM policy: API Gateway management reads map to `apigateway:GET` (its permissions are HTTP verbs), listed as a read-only exception in `action_overrides.yaml`.
- Trial: no ALBs, REST APIs, distributions or web ACLs; both tasks clean, no errors.
- Affects: WAF-01, WAF-02, APIGW-01, CF-02.

### D-048 CloudFront, KMS and API Gateway check definitions
- CloudFront (global, once per account):
  - CF-01: custom origins whose OriginSslProtocols include SSLv3, TLSv1 or TLSv1.1; distributions with only S3 origins are skipped.
  - CF-02: WAF-01's `shared/waf.py` (distribution `WebACLId`).
  - CF-03: logging enabled when legacy standard logging is on or a CloudWatch Logs delivery source (standard logging v2, us-east-1) names the distribution.
  - CF-04: viewer minimum protocol below TLSv1.2 (SSLv3, TLSv1, TLSv1_2016, TLSv1.1_2016); the default `*.cloudfront.net` certificate always accepts TLSv1 and is flagged.
  - CF-05: any cache behavior with ViewerProtocolPolicy `allow-all`.
  - CF-06 (remark: S3 origins only): S3 REST origins need OAI or OAC; S3 website endpoints are vulnerable (they require a public bucket); distributions without S3 origins are skipped.
  - CF-07 (partial; remark: only POST apps): a behavior allowing POST without a field-level encryption config is vulnerable; otherwise MANUAL_REVIEW.
- KMS (customer managed keys, not pending deletion; AWS managed keys are excluded):
  - KMS-01: automatic rotation off, for symmetric KMS-origin keys only; asymmetric, HMAC, imported and custom-store keys are skipped with a note.
  - KMS-02: key policy allowing Principal `*` without conditions, or granting principals in other accounts (same evaluation as VPC-06).
- API Gateway:
  - APIGW-01: WAF-01's `shared/waf.py` (REST stage `webAclArn`).
  - APIGW-02: REST stage execution logging (`*/*` loggingLevel INFO or ERROR).
  - APIGW-03: REST stages with a cache cluster must set `cacheDataEncrypted`; stages without cache are skipped.
  - APIGW-04 (partial): non-PRIVATE REST APIs with no resource policy, or a policy allowing Principal `*` without conditions; method authorizers and API keys are for the reviewer.
  - APIGW-05: access logging on API Gateway v2 (HTTP/WebSocket) stages, as the title says, and on REST stages too; `rating_condition` public/private.
  - APIGW-06: client certificates past their expiration date (unknown date counts as expired).
- IAM policy: API Gateway v1/v2 reads map to `apigateway:GET`.
- Trial: no distributions, customer managed keys or APIs in the account; no errors (AWS managed keys were read and excluded).
- Affects: CF-01..07, KMS-01..02, APIGW-01..06.
