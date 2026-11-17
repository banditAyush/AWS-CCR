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

### D-049 Redshift, EMR, CloudFormation, ASG, MQ and Neptune check definitions
- Public data clusters (`shared/public_cluster.py`, owner REDSHIFT-02; EMR-01 reuses it): vulnerable when the cluster has a public endpoint (Redshift `PubliclyAccessible`, EMR master node with a public EC2 DNS name). Security groups are evaluated with EC2-08's logic and the reason says whether they are also open to the internet.
- Redshift (provisioned clusters; Serverless not covered): REDSHIFT-01 unencrypted ("No encryption present") or AWS managed key ("not using CMK", KMS DescribeKey); REDSHIFT-03 attached security groups via `shared/sg_resource_check.py`; REDSHIFT-04 `require_ssl` must be true in the cluster parameter group; REDSHIFT-05 needs both `enable_user_activity_logging=true` and audit logging (the log is only written with audit logging on); REDSHIFT-06 DescribeLoggingStatus `LoggingEnabled`; REDSHIFT-07 `AllowVersionUpgrade`.
- EMR (active clusters): EMR-01 also records the account's EMR block public access setting as evidence. EMR-02 reads the cluster's security configuration: none or at-rest off is "No encryption present"; SSE-S3, or local disks without a KMS/custom key provider, is "not using CMK"; in-transit encryption off is vulnerable as well.
- CloudFormation: CFN-01 evaluates stack service roles with IAM-05's role logic (`shared/iam_role_check.py`); `rating_condition` is "PassRole attached to user" when any IAM user may call iam:PassRole (those users are evidence), otherwise the "No PassRole" row. Stacks without a service role are skipped with a note. CFN-02 covers root stacks only (nested stacks inherit protection).
- ASG-01 (partial; owner EC2-05): the default and latest version of every launch template and every launch configuration are scanned with `shared/user_data_secrets.py`; values are never stored; no matches stays MANUAL_REVIEW.
- Amazon MQ: MQ-01 `AutoMinorVersionUpgrade`; MQ-02 outdated when DescribeBrokerEngineTypes offers a newer version of the engine, or the version is no longer offered; MQ-03 general log export (and audit for ActiveMQ); MQ-04 `PubliclyAccessible`.
- Neptune (read through the RDS API, engine `neptune`): NEPTUNE-01 cluster IAM authentication (RDS-12 verdict); NEPTUNE-02 instance auto minor version upgrade (RDS-08 verdict); NEPTUNE-03 backup retention below `thresholds.backup_retention_days` (default 7); NEPTUNE-04 storage encryption with CMK check.
- Tests: moto for Redshift, CloudFormation, ASG and Neptune data shapes; fixture clusters/brokers for EMR (security configurations) and MQ.
- Trial: none of these resources exist in the user's account in ap-south-1; no errors (ASG-01 MANUAL_REVIEW).
- Affects: REDSHIFT-01..07, EMR-01..02, CFN-01..02, ASG-01, MQ-01..04, NEPTUNE-01..04.

### D-050 CloudWatch, ACM, Elastic Beanstalk, Config, Route 53 and SNS check definitions
- Built by a subagent (group A) under the lead's brief; definitions below are from its notes, reviewed on integration.

### CloudWatch (CW), regional
| ID | Module | Logic |
|---|---|---|
| CW-01 | alarm_without_action_present | Metric and composite alarms (DescribeAlarms). Vulnerable if ActionsEnabled is false or AlarmActions is empty. OK or INSUFFICIENT_DATA actions alone do not count. |
| CW-02 | no_cloudtrail_config_changes_alarm_present | One resource per region (`cw/common.py`). Compliant if some trail covering the region (CloudTrailCollector.trails, shadow trails included) is logging, sends to CW Logs, and its log group has a metric filter covering CreateTrail, UpdateTrail, DeleteTrail, StartLogging and StopLogging. The filter's metric also needs an alarm with actions enabled whose SNS action topic has at least one confirmed subscription. |
| CW-03 | no_sign_in_failures_alarm | Same chain. The filter must match ConsoleLogin with errorMessage "Failed authentication", and the trail must have IncludeGlobalServiceEvents. |
| CW-04 | cloudwatch_event_bus_exposed | ListEventBuses, then DescribeEventBus per bus for its policy. Uses the VPC-06 `findings()` (unconditional public principal or foreign accounts). `arn:aws:iam::*:root` counts as `*`. An unparseable policy is vulnerable. |

Draft decision: **CloudWatch checks (CW-01..CW-04)**
- CW-01: an alarm needs an enabled ALARM-state action. OK-only and insufficient-data-only actions are flagged (conservative).
- CW-02/03 follow the CIS 4.x audit chain, including the SNS subscriber requirement. Lambda and other non-SNS actions do not satisfy it (conservative, CIS wording). Each region gets one resource, named "<label> alarm", with id `account:region:check-id`. The reason gives the furthest stage reached: no CW Logs trail, not logging, no filter, no alarm, actions disabled, or no subscribed topic.
- Pattern matching ignores whitespace and accepts quoted or unquoted values. It does not match `!=`. Patterns that use only some of the events do not match. Metric-math alarms are not found by DescribeAlarmsForMetric (limitation).
- If a trail's evaluation fails and no other trail is compliant, no resource is added, so the check is ERROR and never a false VULNERABLE or clean.
- The log group's region is taken from the trail's CloudWatchLogsLogGroupArn, and filters and alarms are read there (collector created for that region).
- CW-04 uses the same exposure definition as VPC-06/KMS-02 (D-043/D-048). A bus with no policy is compliant (same-account only).
- Reused read-only: `services/ct/collector.CloudTrailCollector` (trails, trail_status) and `services/sns/collector.SnsCollector`.

### ACM, regional
| ID | Module | Logic |
|---|---|---|
| ACM-01 | expired_certificate_present | Every certificate (ListCertificates with Includes.keyTypes = all KeyAlgorithm enum values, then DescribeCertificate). Vulnerable if Status is EXPIRED or NotAfter is in the past, in use or not. |
| ACM-02 | transparency_logging_disabled | AMAZON_ISSUED certificates only. Vulnerable if Options.CertificateTransparencyLoggingPreference is not ENABLED. A missing preference is flagged too. |

Draft decision: **ACM checks**
- ListCertificates returns only RSA_2048 by default, so every key type is requested, read from the botocore enum.
- ACM-01 flags unused expired certificates too; the reason says whether the certificate is in use. There is no "expiring soon" threshold (the title says expired).
- ACM-02 skips IMPORTED and PRIVATE certificates with a note. A missing preference is flagged for review (conservative).
- Names are "<domain> (<certificate id>)" because several certificates can share a domain.

### Elastic Beanstalk (EB), regional
| ID | Module | Logic |
|---|---|---|
| EB-01 | access_logging_disabled_for_beanstalk_alb | Lists environments that are not terminated, then DescribeEnvironmentResources gives LoadBalancers[].Name (name or ARN). That is resolved through `services/elb/collector.ElbCollector` (via `elb/common.load_balancers`). `shared/elb_logging.access_logging` (owner ELB-01) decides. |
| EB-02 | https_not_enforced_for_beanstalk_load_balancers | Vulnerable if there is no HTTPS/SSL/TLS listener, or if any plaintext listener exists. ALB: an HTTP listener is accepted only if its default action redirects to HTTPS. Classic: HTTP/TCP is plaintext. NLB: TCP/UDP is plaintext. |

Draft decision: **Elastic Beanstalk checks**
- One resource per (environment, load balancer), named "<env> (<lb name>)", with id "<env id>/<lb name>". Environments without a load balancer (single instance or worker) are skipped with a note. Gateway LBs are skipped.
- An LB named by the environment but missing from DescribeLoadBalancers produces a NotFound CheckError (ERROR), never clean.
- EB-01 covers Classic and NLB as well as ALB (same risk; conservative).
- EB-02 looks only at the HTTP listener's default action. Path rules that forward plaintext are not inspected (ElbCollector has no DescribeRules, and it is not mine to edit).
- moto gap: DescribeEnvironmentResources (and DescribeConfigurationSettings) are not implemented. `environment_resources` is stubbed in tests, pointing at real moto LBs.

### AWS Config (CONFIG), regional
| ID | Module | Logic |
|---|---|---|
| CONFIG-01 | config_not_enabled | One resource per region. Vulnerable if there is no recorder, no recorder is recording, a recorder's lastStatus is FAILURE, or there is no delivery channel. Adds a reviewer note for the "external service" rating condition. |
| CONFIG-02 | global_resources_not_enabled | Compliant if a recording recorder covers AWS::IAM::User, Group, Role and Policy. That means allSupported plus includeGlobalResourceTypes, an inclusion list naming all four, or an exclusion strategy that excludes none of them. |

Draft decision: **AWS Config checks**
- These checks always emit one region-level resource, so they are never NOT_APPLICABLE ("no recorder" is vulnerable). Resource name: recorder name(s), or "AWS Config" when there is none.
- CONFIG-02 evaluates every region and flags regions that do not record global types. AWS recommends recording them in one region only, so a note tells the reviewer to accept other regions when one region covers them (flag more).
- Remark "RDS clusters etc": only the IAM types are required. includeGlobalResourceTypes covers only IAM types today (limitation, noted).

### Route 53 (R53), global (region None; resolver calls in the VPC's region)
| ID | Module | Logic |
|---|---|---|
| R53-01 | dns_query_logging_is_disabled | Public zones: a query logging config (ListQueryLoggingConfigs, account-wide, mapped by zone). Private zones: every associated VPC (GetHostedZone VPCs) has an ACTIVE Resolver query-log association in that VPC's region (route53resolver ListResolverQueryLogConfigAssociations). |
| R53-02 | dnssec_signing_disabled | Public zones: GetDNSSEC ServeSignature must be SIGNING. Private zones are skipped with a note. |
| R53-03 | dangling_dns_records_present | CNAMEs and alias records pointing at S3 (bucket must be in this account), CloudFront (distribution DomainName), ELB (DNSName in the region taken from the host name) and EB (live environment CNAME). Also public-zone NS delegations to awsdns servers, which need a hosted zone of that name in this account sharing a name server. A missing target is vulnerable. Other AWS-hosted targets and public A/AAAA IPs go to evidence, and the result becomes MANUAL_REVIEW when nothing is vulnerable. |
| R53-04 | spf_not_in_use | Public zones: exactly one `v=spf1` TXT/SPF record at the apex. Also vulnerable for no record, more than one (permerror), `+all`/`all` or `?all`. `~all` and `-all` are accepted. |

Draft decision: **Route 53 checks**
- Zone names are "<domain> (<zone id>)" because public and private zones can share a name. ARN: `arn:<partition>:route53:::hostedzone/<id>`.
- R53-01: private zones cannot use public query logging, so Resolver query logging on every associated VPC is required (conservative). A private zone with no VPC is compliant (it cannot be queried).
- R53-03 ("not found in this account"): a target owned by another account is flagged too, and the reviewer confirms. Bucket-less S3 endpoints and S3 website aliases use the record name as the bucket name. S3 access points and object lambda are unverifiable. Targets that are not AWS endpoints are ignored; DNS resolution is out of scope. Public IPs in A/AAAA records (`ipaddress.is_global`) cannot be checked from a global task, so the check asks for MANUAL_REVIEW. Expect MANUAL_REVIEW to be common for this check.
- R53-03 reuses read-only `S3Collector.buckets`, `CloudFrontCollector.distributions`, `ElbCollector.v2/classic_load_balancers` (per region) and `EbCollector.environments` (per region). One resource per verified record: "<record name> <type>[ [set id]]".
- moto gaps: CreateQueryLoggingConfig rejects without a log-group resource policy, so `query_logging_configs` is stubbed in tests. GetDNSSEC always returns NOT_SIGNING, so the SIGNING case is stubbed.

### SNS, regional
| ID | Module | Logic |
|---|---|---|
| SNS-01 | sns_topic_encryption | No KmsMasterKeyId gives "No encryption present". `alias/aws/...`, or a key whose DescribeKey KeyManager is AWS, gives "Encryption present, not using CMK". `rating_condition` is set on vulnerable topics. |
| SNS-02 | sns_topic_publicly_accessible_for_publishing_subscription | Vulnerable if an Allow statement has a public principal, no Condition, and grants SNS:Publish, Subscribe or Receive (wildcards and NotAction count, via `iam_policy.allows_action`). |
| SNS-03 | sns_topic_exposed | VPC-06 `findings()` over any action: an unconditional public principal or foreign accounts. |

Draft decision: **SNS checks**
- SNS-02 is the narrow publish/subscribe case and SNS-03 the broad any-action plus cross-account case. Both follow D-043: any Condition means not public. An unparseable policy is vulnerable ("review manually").
- SNS-02/03 TBD rows (URL in a public codebase vs internal) cannot be decided from the API, so no `rating_condition` is set.
- SNS-01 resolves the key through `services/kms/collector.KmsCollector.describe_key` (read-only). A failed lookup is an ERROR for that topic.

### D-051 SQS, SES, Secrets Manager, Security Hub, DynamoDB, ECR, Glue and SSM check definitions
- Built by a subagent (group B); definitions below are from its notes, reviewed on integration. DDB-02 (both PITR and a backup required) and SSM-01 (every non-SecureString parameter flagged) are deliberate conservative readings; confirm in review.

### Common definitions (all services)
- **CMK test (`key_manager`)**:
  - `alias/aws/...` counts as AWS managed, with no call.
  - A key ARN in another account counts as customer managed without a call, because AWS managed keys cannot be shared across accounts.
  - Any other key is resolved with `KmsCollector.describe_key`, in the region taken from the key ARN. A failed DescribeKey is a per-resource error (`record_error`, resource skipped). It never reads as compliant.
- **Exposure tests (SQS-02, SES-02, ECR-01)** reuse `vpc_endpoint_exposed.findings`. A resource is vulnerable when an Allow statement has Principal `*` and no Condition, or when it names principals in a foreign account. Statements with conditions (for example SNS `aws:SourceArn`) count as compliant. This matches D-043 and KMS-02.

---

### SQS
| ID | Module | Logic |
|---|---|---|
| SQS-01 | sqs_queue_encryption | SSE-KMS with a CMK is compliant. SSE-SQS or alias/aws/sqs is "Encryption present, not using CMK". No SSE is "No encryption present". |
| SQS-02 | sqs_queue_exposed | Queue `Policy` attribute through `findings()`. A public unconditional statement gets rating_condition "Queue URL publicly accessible". A foreign account is flagged but gets no rating_condition, and a note says the reviewer chooses. |

Calls: ListQueues (paginated), GetQueueAttributes(All).

#### Draft decision: SQS check definitions
- SQS-01: only SSE-KMS with a customer managed key is compliant. SSE-SQS and the AWS managed key (alias/aws/sqs) are "Encryption present, not using CMK"; no SSE is "No encryption present".
- SQS-02: a queue policy statement allowing Principal `*` without a Condition sets rating_condition "Queue URL publicly accessible". Principals in other accounts are also flagged (conservative). Neither rating row clearly fits that case, so no rating_condition is set and a note asks the reviewer to choose. The "Internal use only" row is never assigned automatically.
- Gaps: none, moto covers everything used.

### SES (SES v2 API, boto3 `sesv2`, IAM prefix `ses`)
| ID | Module | Logic |
|---|---|---|
| SES-01 | dkim_disabled | Compliant only if `DkimAttributes.SigningEnabled` is true and `Status == SUCCESS`. Enabled but PENDING or FAILED is flagged. |
| SES-02 | exposed_ses_identities | Every sending-authorization policy (`GetEmailIdentity.Policies`) goes through `findings()`. Vulnerable on public unconditional statements or foreign accounts. |
| SES-03 | ses_identity_unverified | `VerificationStatus != SUCCESS`. |

Calls: ListEmailIdentities (boto3 has no paginator, so the collector loops over NextToken by hand) and GetEmailIdentity (one call per identity, memoised and shared by all three checks).

#### Draft decision: SES check definitions
- The SES v2 API is used: one GetEmailIdentity gives DKIM, verification and policies.
- SES-01: DKIM signing must be enabled and its status must be SUCCESS. Signing that is enabled but pending or failed signs no mail, so it is flagged (conservative). Email-address identities are evaluated too; they report the DKIM state inherited from their domain.
- SES-02: the remark ("can't be used by every user to send emails") is read as sending-authorization policies. A policy is exposed if it allows Principal `*` without a Condition or grants another account. IAM policies inside the account that allow `ses:SendEmail` on `*` are not evaluated here; that belongs to the IAM permissive-policy checks. A reviewer may want a reviewer note about this.
- SES-03: the authoritative field is `VerificationStatus`. `VerifiedForSendingStatus` is recorded in details.
- moto gap: SES v2 in moto always returns DKIM off and VerificationStatus SUCCESS, so the DKIM/verification variants are fixture-stubbed on `SesCollector.identity`. Policies use real moto (`create_email_identity_policy`).

### Secrets Manager (SM)
| ID | Module | Logic |
|---|---|---|
| SM-01 | secrets_not_encrypted_using_cmk | No `KmsKeyId`, or alias/aws/secretsmanager, is vulnerable. Any other key goes through `key_manager`. |
| SM-02 | secret_rotation_not_enabled | `RotationEnabled` false is vulnerable. Rotation rules and last-rotated date go in details. When findings exist, a note says secrets that are API keys for external services may be excluded (the rating condition). |

Calls: ListSecrets only. GetSecretValue is never called, and DescribeSecret and GetResourcePolicy were not needed because ListSecrets carries KmsKeyId, RotationEnabled and RotationRules. A test asserts that no `get_secret_value` operation is recorded and that the secret string never appears in output.

#### Draft decision: Secrets Manager check definitions
- The checks use only ListSecrets metadata; secret values are never read.
- SM-01: the AWS managed key (no KmsKeyId, or aws/secretsmanager) is not a CMK.
- SM-02: a secret is vulnerable when automatic rotation is disabled. The rating condition (not an API key for an external service) cannot be decided automatically, so findings carry a reviewer note. Service-managed secrets (`OwningService`) are included, and `owning_service` is recorded in details.

### Security Hub (SECHUB)
| ID | Module | Logic |
|---|---|---|
| SECHUB-01 | security_hub_disabled | One resource per region, named "Security Hub (<region>)". DescribeHub returning `InvalidAccessException` (not subscribed) is vulnerable. If the hub is enabled, enabled standards are attached as evidence (`add_evidence`; a failure there does not error the check). |

#### Draft decision: Security Hub check definitions
- `InvalidAccessException` from DescribeHub means "not subscribed", which counts as disabled and vulnerable. Every other error, AccessDenied included, propagates as ERROR. A test covers this by denying `Collector.call`.
- The rating condition (no external service used for the same purpose) is a reviewer note on findings.
- With one hub resource per region, there is no NOT_APPLICABLE case.
- moto gap: GetEnabledStandards is not implemented (it returns 404), so tests stub `SecurityHubCollector.enabled_standards`.

### DynamoDB (DDB)
| ID | Module | Logic |
|---|---|---|
| DDB-01 | table_encryption_not_using_cmks | No `SSEDescription` (AWS owned key) is vulnerable. SSE-KMS with an AWS managed key is vulnerable. A CMK is compliant. |
| DDB-02 | backup_and_restore_not_enabled | Owner RDS-09, using `shared/backups.py`. Compliant only if PITR is ENABLED **and** backups exist. Backups means AWS Backup recovery points (`aws_backup_protected`) or an AVAILABLE DynamoDB backup from ListBackups(ALL). Only one of the two is `PARTIAL` ("Either backups or PITR enabled"); neither is `NO_BACKUPS`. |
| DDB-03 | table_deletion_protection_disabled | `DeletionProtectionEnabled` false. |

Calls: ListTables, DescribeTable, DescribeContinuousBackups, ListBackups (BackupType=ALL, region-wide, memoised), and backup:ListProtectedResources (shared).

#### Draft decision: DynamoDB check definitions
- DDB-01: the AWS owned key (the default, no SSEDescription) and the AWS managed key (aws/dynamodb) are both "not using CMK".
- DDB-02 reads the rating rows literally: "Either backups or PITR enabled" is a vulnerable row, so a table needs **both** PITR and a backup to be compliant. A backup is an AWS Backup recovery point or any AVAILABLE DynamoDB backup (on-demand, system or AWS_BACKUP type).
  - This differs on purpose from RDS-09, where retention > 0 is compliant. RDS automated backups are snapshots plus PITR, while DynamoDB PITR is PITR only. **Confirm in review.** The lenient alternative would make PITR alone compliant.
  - If AWS Backup or ListBackups cannot be read, the error is recorded with a note and only the remaining sources are used. The status can therefore be VULNERABLE (partial) with errors attached, never clean.
- DDB-03: DeletionProtectionEnabled false is vulnerable.
- moto gap: ListProtectedResources is not implemented (D-042), so tests stub `BackupCollector.protected_resources`.
- Note: someone else has modified `services/backup/collector.py` in the working tree. `protected_resources()` is still there, and DDB-02 depends on it.

### ECR
| ID | Module | Logic |
|---|---|---|
| ECR-01 | ecr_repository_exposed | GetRepositoryPolicy through `findings()`. `RepositoryPolicyNotFoundException` means no policy, which is compliant. Public unconditional statements or foreign accounts are vulnerable (remark: cross-account). |
| ECR-02 | scan_on_push_disabled_for_images | Registry plus repository level (remark). Compliant when a registry rule with frequency SCAN_ON_PUSH or CONTINUOUS_SCAN has a WILDCARD filter matching the repository name, or when the scan type is BASIC and the repository-level `scanOnPush` is true. With ENHANCED scanning the repository flag is ignored, as AWS ignores it. The registry config is attached as evidence; failing to read it is ERROR. |
| ECR-03 | ecr_repo_not_encrypted_using_cmk | AES256 is vulnerable. KMS/KMS_DSSE without `kmsKey`, or with an AWS managed key, is vulnerable. A CMK is compliant (remark: verify `kmsKey`). |

Calls: DescribeRepositories, GetRepositoryPolicy, GetRegistryScanningConfiguration.

#### Draft decision: ECR check definitions
- ECR-01: same exposure rule as VPC-06 and KMS-02. A missing repository policy is compliant.
- ECR-02: effective scan-on-push is a matching registry rule (SCAN_ON_PUSH, or CONTINUOUS_SCAN, which also scans on push), or the repository-level flag under BASIC scanning only. Under ENHANCED scanning a repository that relies only on its own flag is flagged, and the reason says the flag is ignored.
- ECR-03: AES256 and the AWS managed aws/ecr key are not CMKs.
- moto gaps: none for the calls used. The ENHANCED case and the AWS-managed-key case are fixture-stubbed.

### Glue
| ID | Module | Logic |
|---|---|---|
| GLUE-01 | data_catalog_encryption | One resource per region, "Glue Data Catalog (<region>)". CatalogEncryptionMode DISABLED is "No encryption present". SSE-KMS with an AWS managed key (or no key) is "Encryption present, not using CMK". Connection password encryption being off is also vulnerable and sets "No encryption present". |
| GLUE-02 | security_configuration_not_defined | Each job and crawler is checked. Vulnerable when no security configuration is attached, the named configuration does not exist, or the configuration leaves S3, CloudWatch Logs or job-bookmark encryption DISABLED (the three settings in the remark). No jobs and no crawlers is NOT_APPLICABLE. |

Calls: GetDataCatalogEncryptionSettings, GetSecurityConfigurations, GetJobs, GetCrawlers.

#### Draft decision: Glue check definitions
- GLUE-01: connection password encryption is treated as part of catalog encryption (conservative). When it is off, the rating condition is "No encryption present", even if metadata uses a CMK.
- GLUE-02: jobs and crawlers are evaluated; dev endpoints are deprecated and skipped. A security configuration counts only when all three encryption settings are enabled. That applies to crawlers too, even though job bookmarks do not apply to them (conservative). Resource names are "<name> (job)" or "<name> (crawler)" so they stay unique.
- moto: everything used is supported, and tests use moto.

### SSM
| ID | Module | Logic |
|---|---|---|
| SSM-01 | parameter_encryption | String and StringList parameters are "No encryption present", and **every** such parameter is flagged. `details.name_suggests_secret` (a regex on the name: password, secret, token, api key, credential, ...) helps the reviewer triage, and a note explains it. SecureString with alias/aws/ssm is "Encryption present, not using CMK". SecureString with a CMK is compliant. |

Calls: DescribeParameters only. GetParameter(s) is never called, and a test asserts no `get_parameter*` operation is recorded.

#### Draft decision: SSM check definitions
- Only DescribeParameters metadata is used; values are never read.
- Every non-SecureString parameter is flagged "No encryption present" (flag more). A name-based hint marks likely secrets, but it does not decide the outcome. This may be noisy in accounts with many plain configuration parameters, and a reviewer may prefer to flag only the hinted names.
- A SecureString with the AWS managed key (alias/aws/ssm, the default) is "not using CMK".

### D-052 EFS, Inspector, GuardDuty, Network Firewall, SageMaker, WorkSpaces, Kinesis, AppFlow and Backup check definitions
- Built by a subagent (group C); definitions below are from its notes, reviewed on integration.

### Per service

#### EFS (`services/efs/`)
- EFS-01 `file_system_encryption`: not encrypted gives "No encryption present". The AWS managed key gives "Encryption present, not using CMK". A CMK is compliant.
- EFS-02 `backup_disabled` (owner RDS-09): a backup policy of ENABLED is compliant. Otherwise the resource is vulnerable, with `rating_condition` set to `PARTIAL` when AWS Backup has recovery points (`shared/backups.aws_backup_protected`) and `NO_BACKUPS` otherwise. `PolicyNotFound` means not configured.
- Draft decision **EFS checks**:
  - The EFS backup policy is the native backup. A file system covered only by another AWS Backup plan is still vulnerable, with PARTIAL, mirroring RDS-09 (D-042).
  - Collector: `EfsCollector.backup_policy_status` returns None on `PolicyNotFound`; any other error raises.
  - moto gaps: `PutBackupPolicy` is not implemented (patched in tests), and `ListProtectedResources` is not implemented (patched).

#### INSPECTOR (`services/inspector/`)
- INSPECTOR-01 `aws_inspector_not_in_use`: one resource per account and region. Vulnerable if the state is not ENABLED, or if EC2, ECR or Lambda standard scanning is not ENABLED. Lambda code and code-repository states are recorded only. When vulnerable, a note asks the reviewer to verify no external scanner is used instead.
- INSPECTOR-02 `inspector_exclusions`: NOT_APPLICABLE when Inspector is not enabled. Each vulnerable resource is either:
  - a coverage entry with scanStatus INACTIVE (EXCLUDED_BY_TAG, UNMANAGED_EC2_INSTANCE, UNSUPPORTED_OS, ...) belonging to this account, or
  - a SUPPRESS filter.
  When neither exists, one compliant region resource is reported.
- Draft decision **Inspector checks**:
  - Inspector Classic is retired and not read. The Inspector v2 equivalents of Classic "exclusions" are coverage gaps plus suppression rules, and both are flagged (conservative).
  - Partially enabled scanning is flagged.
  - INACTIVE entries include stopped or terminated resources; these are flagged too and the reason names the code, so the reviewer can discard them.
  - moto gaps: ListCoverage is not implemented. BatchGetAccountStatus is patched because of the wrapper (see blocker).

#### GUARDDUTY (`services/guardduty/`)
- GUARDDUTY-01 `guardduty_not_enabled`: with no detector, the region is one vulnerable resource "GuardDuty (<region>)". Each detector is vulnerable unless its Status is ENABLED. Features are recorded as details only.
- Draft decision:
  - There is deliberately no NOT_APPLICABLE case: a region without a detector is the finding.
  - The tracker condition "Verify no external service" is a note.
  - moto covers everything needed.

#### NFW (`services/nfw/`)
- NFW-01 `network_firewall_not_enabled`: one resource per VPC, using the read-only `VpcCollector.vpcs()`. A VPC is compliant if a firewall's VpcId is that VPC or a VPC endpoint association places an endpoint in it. Otherwise it is vulnerable. When a transit-gateway firewall exists in the region, the reason names it so the reviewer can check routing.
- NFW-02 `deletion_protection_not_enabled`: per firewall, using `DeleteProtection`. Subnet and policy change protection are recorded as details.
- Draft decision **Network Firewall**:
  - Per-VPC evaluation flags more than a per-region "any firewall" test. It includes default VPCs.
  - Central inspection (TGW, another account, or third-party appliances) is contextual and noted for manual confirmation.
  - If a firewall cannot be described, that is an error and the VPCs stay flagged.
  - moto gap: ListVpcEndpointAssociations is not implemented and raises a Python NotImplementedError; it is patched in tests.

#### SAGEMAKER (`services/sagemaker/`)
- SAGEMAKER-01 `notebook_data_encryption`: with no KmsKeyId, the volume is encrypted with an AWS managed key, which gives NOT_CMK. A KmsKeyId is classified with KMS.
- SAGEMAKER-02 `root_access_enabled_for_sagemaker_instances`: vulnerable when RootAccess is not "Disabled". The default is Enabled.
- SAGEMAKER-03 `sagemaker_instance_public_internet_acces`: notebooks are vulnerable when DirectInternetAccess is not "Disabled". Studio domains are vulnerable when AppNetworkAccessType is not "VpcOnly".
- Draft decision:
  - SAGEMAKER-01 and -02 cover notebook instances only, which is what the titles name.
  - SAGEMAKER-03 also covers Studio domains, flagging more. The domain is the same exposure.
  - "No encryption present" never applies to notebooks, because the volume is always encrypted.
  - moto gap: domains are patched in tests.

#### WORKSPACES (`services/workspaces/`)
- WORKSPACES-01 `workspaces_storage_encryption`: if either the root or the user volume is unencrypted, the result is "No encryption present", and the reason names the volumes. When both are encrypted, the VolumeEncryptionKey is classified. `alias/aws/workspaces`, or no key at all, gives NOT_CMK.
- Draft decision:
  - A single unencrypted volume is enough for the higher-severity row (conservative).
  - The resource name is `UserName (WorkspaceId)`. WorkSpaces Pools are not evaluated because they have no volume encryption setting.
  - moto gap: creating WorkSpaces needs a registered directory, so fixture data is used.

#### KINESIS (`services/kinesis/`, FirehoseCollector)
- KINESIS-01 `firehose_delivery_stream_server_side_encryption`: depends on the stream's source.
  - **DirectPut:** SSE must be ENABLED. AWS_OWNED_CMK gives NOT_CMK. A CUSTOMER_MANAGED_CMK key is classified.
  - **KinesisStreamAsSource:** Firehose SSE does not apply, so the source stream's encryption is evaluated instead (Kinesis DescribeStreamSummary in the stream's region).
  - **MSKAsSource / DatabaseAsSource without SSE:** vulnerable without a `rating_condition`, and the reason says source encryption was not evaluated.
- Draft decision:
  - SSE status other than ENABLED (for example ENABLING_FAILED) is treated as unencrypted.
  - ListDeliveryStreams has no paginator, so the collector loops manually using ExclusiveStartDeliveryStreamName.
  - moto gap: moto does not report SSE `Status`; tests add it.

#### APPFLOW (`services/appflow/`)
- APPFLOW-01 `flow_data_not_encrypted_using_cmk`: DescribeFlow `kmsArn` absent means the AWS managed key, which is vulnerable. Otherwise the key is classified with KMS.
- Draft decision:
  - ListFlows has no paginator, so the collector loops manually on nextToken.
  - moto has no AppFlow, so fixtures are used throughout.

#### BACKUP (`services/backup/`, collector extended; `protected_resources` unchanged)
- Methods added to the collector: `vaults`, `vault_access_policy` (None on ResourceNotFoundException), `vault_notifications` (None on ResourceNotFoundException), `event_rules` (events ListRules, default bus), `rule_targets` (events ListTargetsByRule).
- BACKUP-01 `no_backup_vault_access_policy_configured`: a vault is compliant only when its access policy has a Deny statement covering `backup:DeleteRecoveryPoint`. Wildcards and NotAction are handled. It is vulnerable when there is no policy, when the policy has no such Deny, or when the policy cannot be parsed.
- BACKUP-02 `backup_vaults_not_encrypted_using_cmks`: vulnerable for EncryptionKeyType AWS_OWNED_KMS_KEY, a missing key, or an AWS managed key (`aws/backup`). A customer managed key is compliant.
- BACKUP-03 `no_alerts_for_failed_backup_jobs`: a vault is compliant if either of these alerts on failed jobs:
  - vault notifications with an SNS topic and the event BACKUP_JOB_COMPLETED (current; it carries FAILED) or BACKUP_JOB_FAILED (legacy);
  - an ENABLED EventBridge rule on the default bus that has at least one target and a simple pattern: `source` includes aws.backup, `detail-type` is absent or includes "Backup Job State Change", `detail.state` is absent or includes FAILED, and `detail.backupVaultName` is absent or includes the vault.
- Draft decision **AWS Backup checks**:
  - BACKUP-01 goes beyond "a policy exists" and requires a Deny on recovery point deletion (conservative interpretation of the control's purpose).
  - All vaults returned by ListBackupVaults with default parameters are evaluated, including Default and service-created vaults.
  - BACKUP-03: EventBridge rules with complex patterns, on custom buses, or in other accounts are not counted, and a note says so. If rules cannot be read, the vault is recorded as an error.
  - moto gaps: GetBackupVaultAccessPolicy, GetBackupVaultNotifications and ListProtectedResources are not implemented (moto returns 404, which the wrapper classifies as NotFound). These are patched in tests.

### D-053 Integration of the parallel service work
- Phase 7's last 29 services were built in parallel: the lead plus three subagents (user decision), each subagent confined to its own service and test folders with no AWS calls and no commits. The lead integrated shared changes, ran all gates and the live runs, and committed per service.
- Shared helpers consolidated: `shared/kms_keys.py` (`key_manager`, `cmk_verdict`, `NO_ENCRYPTION`, `NOT_CMK`; merged from two agents' copies) and `shared/resource_policy.py` (`findings`, moved from the VPC-06 module; used by VPC-06, KMS-02, SQS-02, SES-02, ECR-01, CW-04, SNS-03). Older checks (S3-07, RDS-10, REDSHIFT-01, NEPTUNE-04) keep their own equivalent CMK logic.
- Core: `inspector2:BatchGetAccountStatus` added to `READ_ONLY_EXCEPTIONS` and to the policy's read-only exceptions. It is the only API that reports whether Inspector is enabled, it changes nothing, and SecurityAudit grants it. Verified against the user's account.
- EB-02: an HTTP listener counts as redirecting only if its default action and every listener rule redirect to HTTPS (or return a fixed response); `ElbCollector.rules` (DescribeRules) added.
- IAM policy: Elastic Beanstalk DescribeEnvironmentResources reads underlying resources with the caller's permissions, so the supporting read actions (CloudFormation, Auto Scaling, EC2, ELB, SQS GetQueueUrl) are granted with it; confirm on a real Beanstalk environment. The policy is now 166 actions, 5,078 of 6,144 characters.
- Trial (ap-south-1, all 23 subagent services): no errors. Vulnerable: CONFIG-01/02 (no recorder), CW-02/03 (no trail to CloudWatch Logs), SECHUB-01, GUARDDUTY-01, INSPECTOR-01 (not enabled), GLUE-01 (catalog not encrypted), NFW-01 (no firewall in either VPC).
- Affects: all Phase 7 services from CW onwards.


### D-054 Engagement folders, run provenance and in-memory credentials (engagement kit, Phase A)
- Context: the tool becomes a per-engagement kit (approved plan: local web UI, AI agent team, Docker image last). Every engagement must start with no previous client data and be reproducible.
- Engagement folder (`src/awsccr/engagement.py`): `engagement.yaml`, its own `checks.yaml` (copied from the defaults), and `runs/`, `masked/`, `vault/`, `work/`, `report/`, `exports/`. `runs/` and `vault/` are owner-only (0700). Creating into a non-empty folder is refused. `awsccr engagement new|show` and `awsccr run --engagement <dir>` (client, checks.yaml and output location come from the folder). Engagement folders live outside the repo; `engagements/` is gitignored as a safety net.
- Provenance: every run records tool version, git commit (`AWSCCR_GIT_COMMIT` overrides, for the container), catalog SHA-256 and the effective checks-config SHA-256 in `summary.json`.
- Pasted temporary credentials: `StaticCredentials` on `Target`, held in memory only (excluded from repr, cannot be loaded from a settings file). They can also be the base for assume-role.
- The dependency lock file moves to the container phase (it only matters for the image, and the UI phase adds dependencies first).
- Affects: core config/session/runner, reporting output, CLI.

### D-055 Pseudonymisation before AI agents (engagement kit, Phase B)
- Context: AI agents run on the user's Claude Pro account (consumer terms: data goes to Anthropic tied to the account; training only if the setting is on). Client identifiers must not leave the laptop; masking is on by default.
- `awsccr mask --engagement E [--run R]` writes `masked/<run>/`: JSON and CSV output with every client identifier replaced by a stable typed token (`ACCOUNT-1`, `IAM-USER-2`, `SG-3`, `S3-BUCKET-1`, `IP-4`). The token map lives in `vault/token_map.json` (0600, folder 0700) and is extended across runs, so tokens stay stable within an engagement.
- Collected identifiers: resource names and IDs (synthetic account-level resources such as "AWS Config" or "Security Hub (<region>)" stay readable); name-like detail fields (user, role, group, members, bucket, description, alias, domain, endpoint, owner, trails, `*_name`); the resource part of customer ARNs; the client and profile names. Then patterns everywhere: account IDs, AWS resource IDs, IAM unique IDs, UUIDs, emails, IPv4 addresses (CIDR prefix kept), customer hostnames. JSON keys are masked too.
- Kept: regions, service principals (`lambda.amazonaws.com`), AWS managed policies and roles, enum values, dates, generic words (`default`), already-masked key IDs (`****AAKL`), CIDRs `0.0.0.0/0` and `::/0`. Composite names are masked piecewise (`default (VPC-2)`, `IAM-USER-1 ****AAKL`). Catalog metadata (`check`) and provenance hashes are copied unchanged; tool metadata is never collected as client data.
- Security-group descriptions are masked whole (they can contain client details), at some cost to readability.
- Verification runs on every mask: the masked copy is scanned for any real value in the token map and for identifier patterns; any problem fails the command with a message that never echoes the value, and the copy must not be given to agents.
- `awsccr unmask --engagement E <src> [--out]` re-identifies locally, into `exports/` by default.
- Over-masking is preferred to leaks: a customer name that is also a common word is replaced wherever it appears.
- Trial: the full 174-check run from the test account (699 files) masks with 38 tokens and zero verification problems; no account ID, user or profile name remains.
- Affects: new `src/awsccr/privacy/`, CLI.

### D-056 Local web UI (engagement kit, Phase C, first version)
- `awsccr serve` (FastAPI + Jinja2 templates + a small plain-JS file; no build step, no CDN: nothing is loaded from outside the machine). Default `127.0.0.1:8080`, engagements in `~/engagements` (`--engagements` or `AWSCCR_ENGAGEMENTS`). Listening beyond localhost is refused unless `--allow-remote` (for the container, published to 127.0.0.1 only). Installed with the `web` extra.
- Flow per engagement: Access (named profile, assume role with ExternalId/MFA, or pasted temporary keys; shows account and identity; the user must confirm the account before Scope opens) → Scope (enabled regions or all, services, this engagement's checks.yaml editor) → Run (background thread, live progress over server-sent events; output to `runs/`, then automatic masking and verification) → Results (status tiles, filters by run/status/service, per-check page with reasons, rating options, details, evidence, errors) → AI review (masked copies and agent outputs; agents come in Phase E) → Downloads (Excel tracker, summary.csv, export zip; close engagement deletes runs, masked copies, token map and drafts after typing the client name; exports are kept).
- Security: requests with a Host header other than localhost are refused (DNS rebinding); every POST carries a per-process CSRF token; credentials live only in server memory and are never rendered back; downloads are confined to `runs/`, `masked/`, `report/`, `exports/`, `work/` of the engagement (never `vault/` or `engagement.yaml`); engagement names are validated; `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- This is the first version for the user's design iterations (user decision: finalise the UI on localhost before containerising).
- Affects: new `src/awsccr/web/`, CLI, `pyproject.toml` (`web` extra; `httpx` for tests).

### D-057 UI polish, results dashboard, engagement folders are never deleted
- User feedback on the first UI: keep the functionality, polish the look (the dark theme was preferred), add service-wise filtering with a visual dashboard, add the user's branding, and do not delete client folders (they may be needed for future reference).
- Dark theme is the default; a header toggle switches to light (remembered in the browser when storage is available). Branding: "aws-ccr by banditAyush" in the header and footer.
- Results dashboard: KPI tiles (checks run, vulnerable checks, affected resources, manual review, errors; clickable filters), a status donut with a legend showing counts and percentages, and a per-service stacked bar (status mix per service, vulnerable/total, click to filter), plus service tabs above the checks table. Status colours use the fixed status palette (critical, serious, warning, good, neutral) and every status badge carries an icon and a label, so status is never colour-only; the table is the accessible view of the same data.
- The close-engagement action (which deleted runs, masked copies, token map and drafts) is removed. Engagement folders are kept; deleting one is a manual decision outside the tool. This supersedes the "close = delete" principle in the engagement-kit plan.
- Runs written before provenance existed render without the tool line (regression test added).
- Affects: `src/awsccr/web/`, tests.

### D-058 Agent-facing commands (`ccr`), masked output only (Phase E1)
- `awsccr agent <cmd>` (wrapped by `scripts/ccr`, which runs it for the current engagement folder): `status`, `checks [--status] [--service]`, `show <ID> [--all]` (JSON), `rerun --checks ...`. All read the latest masked run; none opens `runs/` or `vault/` except `rerun`, which writes a raw run, masks and verifies it, and prints only masked status.
- `rerun` uses the scope saved to `engagement.yaml` by the UI when the user starts a scan (method, profile or role ARN and ExternalId, home region, regions, services, confirmed account ID; never credentials). It refuses without a confirmed scope, for pasted keys or MFA (those re-runs stay in the UI), and when the live account differs from the confirmed one.
- AWS error messages can name accounts and ARNs, so agent commands report only the error type and operation.
- The dashboard aggregation moved to `reporting/summary.py` (shared by the UI and `ccr status`).
- Affects: new `src/awsccr/agentcli.py`, `scripts/ccr`, UI run route, engagement helpers.

### D-059 Agent output schemas, validation and report rendering (Phase E2)
- Pydantic models (`src/awsccr/agents/schemas.py`, extra fields forbidden): `Triage` (`work/triage/<ID>.json`: decision confirm / false_positive / needs_info, rating_condition, potential_impact, justification, evidence_refs, false_positive_resources, confidence), `Finding` (`report/findings/<ID>.json`: the nine report fields; steps with optional commands), `QaReport` (`work/qa.json`), `Approval` (`work/approvals.json`, written by the UI). The same models validate Claude Code subagents and other model backends.
- Potential Impact uses the report tool's four levels; catalog Informational and N/A map to Low. For TBD checks the impact comes from the chosen rating row.
- `ccr validate-work`: schema; file name = check ID; check exists in the masked run; TBD checks must name one of their rating rows; impact consistent with catalog/rating row (triage) or the approval (finding); evidence and affected resources must appear in the masked output of that check; findings only for approved triage; commands must be `aws <service> describe-/get-/list-/lookup-/search-...` (or `aws s3 ls`) with no shell operators; no real identifier from the token map or identifier pattern in `work/` or `report/`. Problems never echo real values.
- `ccr render-report`: `report/findings.md`, findings ordered Critical → Low, each with the fields in the report tool's order (Finding title, Potential Impact, Description, Affected parameters, Affected resources, Business risk, Technical risk, Remediation, Steps to reproduce).
- Affects: new `src/awsccr/agents/{schemas,validate,report}.py`, agent CLI.

### D-060 Reproduction commands for "Steps to reproduce" (Phase E3)
- `data/repro_commands.yaml` holds read-only AWS CLI commands for every active check, generated by `scripts/build_repro.py` from the code: starting at the check module, only the functions it actually uses are followed to the collector methods it calls (including methods passed by reference, e.g. to `memo`), then to the AWS operations those methods make (the `gen-policy` scan). Each operation becomes `aws <cli-service> <operation> <required params as {placeholders}> [--region {region}] --profile {profile}` (botocore model; S3 uses `s3api`; IAM, CloudFront, Route 53, STS without region). Output order is deterministic.
- An `overrides` section (kept on regeneration) replaces a check's generated list where hand-written commands are better. Name-based method matching can add a harmless extra read (e.g. RDS-02 lists EC2 instances because two collectors have an `instances` method); overrides fix such cases.
- `ccr repro <ID> [--resource TOKEN] [--region]` fills region and resource placeholders from the masked resource; the writer must use these commands and never invent them. The validator accepts the two read-only exceptions in CLI form (`iam generate-credential-report`, `inspector2 batch-get-account-status`).
- Tests: every active check has commands, all pass the read-only rule, the committed file equals a fresh generation, LAMBDA-06 no longer inherits S3 commands from a borrowed helper.
- Affects: new `src/awsccr/agents/repro.py`, `scripts/build_repro.py`, `data/repro_commands.yaml`, agent CLI, validator.

### D-061 Agent team specs, rendering and guardrails (Phase E4)
- Versioned specs: `agents/roles/{operator,analyst,writer,qa}.yaml` (purpose, inputs, outputs, DOs, DON'Ts, approval gate, model, tools) and `agents/RUNBOOK.md` (the lead's fixed procedure with three gates: re-runs, triage approval in the UI, findings review). The role prompt (`Role.instructions`) is shared with other model backends.
- `awsccr agent init` (or `ccr init`) renders into an engagement: `.claude/agents/ccr-<role>.md` subagents (frontmatter `name`, `description`, `tools`, `model`), `CLAUDE.md` (runbook + team), `.claude/settings.json`, `.claude/hooks/guard.py`, `.claude/schemas/*.schema.json`, a local `./ccr`, and `.claude/manifest.json` (tool version, commit, spec hash, file hashes). Nothing client-specific is rendered: two engagements get byte-identical files, and re-rendering is idempotent.
- Guardrails, enforced by Claude Code rather than the prompt: allow `Bash(./ccr *)`, reads of `masked/`, `work/`, `report/`, `.claude/`, edits of `work/` and `report/`; deny WebFetch, WebSearch, `aws`/`curl`/`wget`/`pip`/`python`, reads and edits of `runs/`, `vault/`, `exports/`, `engagement.yaml`, `~/.aws`; bypass-permissions mode disabled; telemetry, error reporting, `/feedback` and surveys off via env; transcripts kept 7 days. A PreToolUse hook (exit 2) additionally allows only a single `./ccr` command (no `;`, `&&`, `|`, `$(`), writes only under `work/`/`report/`, and reads or searches only inside the allowed folders, resolving symlinks.
- Subagent models default to `inherit`; a role can be set to a smaller model in its YAML to save Pro usage.
- Affects: new `agents/`, `src/awsccr/agents/render.py`, agent CLI.

### D-062 Pluggable model backends: structured mode for any model (Phase E4b)
- Two ways to run the same roles, writing the same files checked by the same validation: **agentic mode** (Claude Code in the engagement folder, D-061) and **structured mode** (`awsccr ai run --stage triage|write|qa [--backend NAME] [--checks IDS] [--redo]`), which works with any model. Structured mode gives the model no tools: each call carries the role prompt (`Role.instructions()` plus a "structured mode" preamble) and the masked context (`ccr show` view, rating rows and the impact they imply, approval and triage, allowed reproduction commands), and the reply must be one JSON object.
- Replies are parsed (tolerating fences or a sentence around the object) and validated with the pydantic schemas and the `validate-work` checks for that item. The runner retries up to twice, sending the problems back each time. Only valid replies are written. Writer replies must also copy every command from the list they were given (filled `ccr repro` commands). A QA verdict of pass is rejected when the deterministic checks report problems for that finding. Triage covers VULNERABLE and MANUAL_REVIEW checks not yet triaged; write covers approved items whose triage is a confirm; QA covers all findings and merges into `work/qa.json`.
- Adapters over plain `httpx` (now a core dependency; no vendor SDKs): `openai_compatible` (`/chat/completions`, covering OpenAI/ChatGPT, Gemini's OpenAI-compatible endpoint, Azure OpenAI, Ollama, vLLM, LM Studio, LocalAI; optional `json_mode` → `response_format: json_object`) and `anthropic` (`/v1/messages`, API version `2026-10-21`). That version rejects sampling parameters, so temperature and seed are not sent to Claude; depth is set with `effort`, and refusals and cut-off replies are errors. `claude_code` names agentic mode, and the runner refuses it. Calls retry briefly on 408/429/5xx. Error messages carry only the HTTP status and the provider's error type, never keys or prompts.
- Config: `agents/backends.yaml` (template, part of the spec hash) is copied to `<engagement>/backends.yaml` on creation; older engagements fall back to the template. Per backend: type, base_url, model, `api_key_env` (keys come only from environment variables; unknown keys such as `api_key` are rejected), `data_location` local|cloud, temperature (default 0), seed, json_mode, max_tokens, effort, timeout. Each stage has a default backend, and all three default to local Ollama. Claude Code agents may not edit `backends.yaml`.
- Data policy: every backend receives masked data only. Local backends are always allowed. Cloud backends are refused unless named in `allowed_cloud_backends` in `engagement.yaml` (`awsccr ai allow NAME [--revoke]`, later also the UI) after the client agrees.
- `awsccr ai` is a separate command group from `awsccr agent`, so Claude Code agents (limited to `./ccr`) cannot call other models or read their keys from the environment.
- Reproducibility and audit: versioned prompts, schemas and context builder; temperature 0 where accepted. Every call is appended to `work/transcripts/<stage>-<ID>.jsonl` (request, reply, model, usage, latency, problems; masked data only, so it passes the leak check). Every stage run is appended to `work/ai_runs.jsonl` (backend, type, model, data location, counts, tool version, commit, spec hash).
- Prompts show at most 150 resources per check and state the cut explicitly when there are more.
- Affects: new `src/awsccr/agents/{backends/,context.py,runner.py}`, `src/awsccr/aicli.py`, `agents/backends.yaml`; `ccr show` now uses `context.check_view`; engagement creation; `pyproject.toml`.

### D-063 AI review page (Phase E5)
- `/e/{slug}/ai` has four sections:
  - **Readiness:** the masked copy is re-verified against the token map on every page load. It also shows whether the Claude Code team is rendered (with a set-up / re-render button), whether `validate-work` passes (problems listed), and the `cd <folder> && claude` launch command with a Copy button.
  - **Models:** every backend in `backends.yaml` with its model, data location and whether its key variable is set (never the value). Cloud backends have Allow/Revoke buttons; Allow asks the user to confirm that the client agreed. There is one run card per stage (triage, draft findings, QA) with a backend picker; options that are not allowed are disabled, and the server checks the policy again. A run is a background job with live progress over SSE, the same as scans, and only one AI job runs per engagement at a time.
  - **Triage:** pending and invalid items first. For each item: decision, impact, confidence, justification, evidence and false-positive tokens, a link to the scan output, and the user's current decision. For TBD checks there is a rating-row picker, plus an impact override, a note, and Approve / Reject. Decisions are written to `work/approvals.json` through the `Approval` schema. "Approve all pending confirms as proposed" needs a confirmation click.
  - **Findings:** ordered by impact, in the report tool's field order, with a Copy button per field and per finding and the QA verdict and issues. "Show real identifiers" un-masks the preview on the fly (local only, nothing written) and fills `{profile}` with the engagement's saved profile.
- **Export final report** refuses while `validate-work` reports problems. Otherwise it writes masked `report/findings.md`, plus `exports/findings_<UTC>.md` and `exports/findings_<UTC>.zip` (findings.md, findings/*.json and approvals.json) with real identifiers and the profile restored. Exports land next to the other downloads; nothing is deleted.
- The live-progress JS is shared by the Run and AI pages (`[data-events]`); copy buttons and confirm prompts are generic (`data-copy`, `data-copy-from`, `data-confirm`).
- Affects: new `src/awsccr/web/ai.py`, `templates/ai.html`; `app.py` (routes, shared SSE stream), `state.py` (AI jobs), `static/{app.js,style.css}`, `templates/run.html`.

### D-064 Final report: easy to find, QA gate on export (after the E6 dry run)
- E6 found that the Export button was easy to miss (at the bottom of Findings). AI review now opens with a **Final report** card:
  - counts: findings, QA passed and failed, findings with evidence;
  - three steps: capture evidence, export, then use the file (links to the latest exports with an in-page Markdown preview and "Copy all");
  - a successful export lands on its preview.
- Downloads has a **Final report** section listing `exports/findings_*` (newest first, with preview links) above the other exports.
- Export still blocks on validation problems. When findings failed QA or have no QA verdict, the button reads "Export anyway (N not QA-passed)" and asks for confirmation.
- "Approve all pending confirms" keeps its scope: false-positive and needs-info decisions are approved one by one. The user confirmed this is intended.
- Model runs and evidence capture share one background-job panel near the top of the page.

### D-065 Proof-of-concept evidence capture
- **Who runs it.** The user, via "Capture evidence" in the UI (needs connected and confirmed access in this session) or `awsccr evidence --engagement DIR --profile P --account-id ID`. Never agents: it is not an `awsccr agent` command, and its output sits under `runs/`, which agents cannot read.
- **What runs.** For each command step of each finding:
  - tokens are replaced with real values and `--profile` is dropped;
  - steps with a remaining placeholder (a value from an earlier step's output) are marked **manual**;
  - a command must pass the read-only rule and the shell-operator check, both masked and real;
  - a deny-list refuses commands that return confidential values or data content (Secrets Manager secret values, SSM parameters, decryption flags, S3 objects, Lambda code, EC2 Windows passwords, ECR login tokens, STS session or federation tokens; the exact list is `evidence.DENY_RE`);
  - commands run as the AWS CLI via `subprocess` without a shell (timeout 60 s, `--output json --no-cli-pager`).
- **Credentials.**
  - The connected session's frozen credentials are passed only as environment variables. `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` are set to `/dev/null`, so no other profile or role can be used. No pager, and instance metadata is disabled.
  - The live account must equal the scan's confirmed account (`scope.account_id`); the CLI also checks `--account-id`.
- **Output.**
  - JSON is pretty-printed and redacted: Lambda `Environment.Variables` and `UserData` values are fully masked; string values under sensitive key names are masked, except setting-like names (…LastUsed, …Enabled, …Length, …Id, …); every string is scrubbed with `core.redact.scrub_text`.
  - The credential report is decoded to CSV. stderr is kept (NoSuchEntity and AccessDenied are evidence).
  - The report shows the first 40 lines; the full redacted output is a file.
- **Storage.** `runs/evidence/<UTC>/` (0700): `evidence.json` (command as run, time, account, exit code, status, trimmed output) plus `<CHECK>-<step>.txt` (0600). Re-capture creates a new folder; the latest is used.
- **Rendering.**
  - Under each step there is a fenced block (`$ command`, `# captured <UTC> · exit code N`, output), or a one-line manual/refused note.
  - Only the real-identifier view, `exports/findings_<UTC>.md` and the export zip (`evidence/*.txt`) contain evidence.
  - The masked `report/findings.md` never does, and `validate-work`'s leak check stays clean.
  - Findings show an "evidence n/m" badge.
- Affects: new `src/awsccr/evidence.py`; `agents/report.py` (optional evidence callback), `web/{ai.py,app.py,state.py,templates}`, `cli.py`.

### D-066 Repro commands name the resource
- E6 QA found commands that prove nothing about the affected resource, e.g. `aws iam list-mfa-devices` without `--user-name` lists the caller's own devices.
- The generator now also renders *optional* resource-identifying parameters as `--flag {placeholder?}`: UserName, RoleName, InstanceIds, GroupIds, VpcIds, NetworkAclIds, DBInstanceIdentifier, DBClusterIdentifier, repositoryNames. This affects 68 commands.
- `fill()` keeps such a flag only for a resource of a matching `resource_type`. IAM names come from the ARN path, other types use the resource ID. Otherwise the flag is dropped, so the command still runs account-wide. `ccr repro` without `--resource` drops them all.
- The writer role now runs `./ccr repro <ID> --resource <token>` for each affected resource (at most five) and says what each output proves. Commands that need a value from an earlier step stay as printed, with the source named.

### D-067 AWS CLI command names, command order, and Markdown that renders literally
- **CLI names.** The generator used botocore service names, but the AWS CLI exposes some services under other names. In the evidence run every `aws config ...` command failed with "invalid choice". `CLI_SERVICE` now maps `config` to `configservice` and `codedeploy` to `deploy` (alongside `s3` to `s3api`).
  - Findings drafted before the fix are handled too: evidence capture and the report rewrite the old name (`normalize_cli`), so they need no redraft (D-068: this is not a validation problem).
  - `scripts/check_repro_cli.py` checks every catalog command offline against the installed AWS CLI (`--generate-cli-skeleton`: service, operation and every flag). Result: 161 of 161 valid. Run it after regenerating the catalog.
- **Order.** Generated commands now list `list-*` first, then `describe-*`, then `get-*`, then the rest. Calls that need an identifier come after the listing that provides it.
- **NFW-01 override.** `describe-firewall` needs a firewall name or ARN although the API model marks neither as required, so the override lists firewalls first and describes one only by name.
- **Markdown export.**
  - Agent-written text is escaped for Markdown (`&`, `<`, `>` as entities; `` \ ` * _ [ ] | # `` backslash-escaped). Before this, a description containing `--user-name <user>` was swallowed as an HTML tag in IAM-04.
  - Every command is a fenced code block indented under its numbered step (indent follows the number width, so step 10+ stays in the list). The fence is longer than any backtick run in the output.
  - Manual and refused notes are italic.
  - Copy-paste fields stay plain text.
  - Evidence passes structured `StepOutput` (code or note) to the renderer.
- `markdown-it-py` (dev only) lets the tests render the Markdown the way GitHub and VS Code do.
- Affects: `agents/{repro,report,validate}.py`, `evidence.py`, `web/ai.py`, `data/repro_commands.yaml`, new `scripts/check_repro_cli.py`, `pyproject.toml`.

### D-068 Old CLI names do not block export; export messages shown where the page lands
- In D-067, `validate-work` reported old `aws config` commands as problems. Export refuses on any validation problem, so the user's re-export after "Capture again" was refused. The error banner sat above the Final report card the page had scrolled to, so it went unseen, and the old export looked like the new one.
- Old names are corrected wherever they are used (capture, Markdown, copy fields), so they are no longer a validation problem. `cli_name_problem` remains for tests.
- Export and capture messages now appear inside the Final report card (`xmsg`/`xerr`), with a link to the listed problems. Page-level messages stay at the top.

### D-069 Visual redesign: "night ledger"
- **Direction.** Built with the `frontend-design` and `ui-ux-pro-max` skills. The generic suggestion from `ui-ux-pro-max` (Inter on slate with an emerald accent) was rejected as a template default. Its checklist was kept: contrast, focus, reduced motion, and 375 to 1440 px widths.
- **Type.**
  - Atkinson Hyperlegible Next for the UI, and Atkinson Hyperlegible Mono only where the content is code (IDs, tokens, commands).
  - The Braille Institute designed these faces so similar letterforms are hard to confuse. That matters in a tool full of identifiers such as `IAM-USER-1`, `0`/`O` and `l`/`1`/`I`.
  - The fonts are bundled locally under `web/static/fonts/` with their OFL licences (no CDN; works offline). The main face is preloaded.
- **Colour.** Navy surfaces (`#111820`, `#18212b`, `#202b37`) and an ice accent (`#6fd3e6` dark, `#0b6e85` light). Cyan is the only hue family the status scale leaves free, so the accent never reads as a state.
  - Measured with the `dataviz` contrast functions: all text tokens are at least 4.5:1 on every surface in both themes, and form-field borders are at least 3:1 (WCAG 1.4.11).
  - Each status has a text-ink variant at least 4.5:1, so status-coloured words stay readable.
- **Status palette.** The dataviz reference status steps stay, except **Error, which moves from orange to orchid** (`#c75fd6` dark, `#a845c0` light).
  - The validator measured orange Error next to yellow Manual review at ΔE 13.6, below the floor of 15 even for full colour vision. Orchid measures 21.6 from Vulnerable's red and 11.3 under colour-blind simulation.
  - Error is not a severity anyway (the tool could not check).
  - The bright warning yellow stays in light mode: every darker amber collapsed into the green for red-green colour blindness (ΔE 1.8 to 2.7). Status colour never carries meaning alone: icon, label, legend and 2 px gaps.
- **The one bold element.** The header step tabs became an engagement rail: six connected nodes, filled when the step is done (derived from disk: scans, triage, findings, exports), with the current page ringed and underlined. On phones only the nodes show.
- **Removed template tells.**
  - Five identical KPI cards with coloured stripes became one verdict strip with hairline dividers (drawn by a 1 px grid gap, so they survive wrapping). A figure is tinted only when non-zero.
  - All-caps table headers and labels are gone.
  - Shadows are gone from static cards (they stay only on the sticky header).
  - The pill tab bar is gone.
- **Results layout.** Run details (scan, regions, start and finish, tool version and catalog hash when recorded) moved from the subtitle to a panel under the donut. The service list fades at the bottom to show it scrolls.
- **Accessibility.** A skip link, `aria-current` on the rail, visible `:focus-visible` rings, 42 px controls, and `prefers-reduced-motion` respected.
- Affects: `web/static/{style.css,fonts/}`, `web/templates/{base,results,ai,home}.html`, `web/app.py` (step progress), `pyproject.toml` (package data).

### D-070 Engagement documentation (Phase F)
- `docs/ENGAGEMENT_GUIDE.md` is the end-to-end procedure, following the UI's six steps:
  - **Before:** read-only policy, profile, written agreement on AI and cloud use, and the Claude data settings (training off, no `/feedback`, the folder's own telemetry settings).
  - **The six steps:** Access, Scope, Run, Results, AI review (agentic and structured modes, approvals, findings review), and Evidence and export.
  - **After:** folders are kept; real data lives in `runs/`, `vault/` and `exports/`.
  - **Troubleshooting:** built from the issues hit in the E6 dry run.
- `docs/COMMANDS.md` is a one-page quick reference of every command (CLI, `./ccr`, structured mode, evidence, maintenance scripts, environment variables). It marks which commands call AWS (all read-only). Every documented `awsccr` and `./ccr` command was parsed against the real CLI parser before commit.
- The README leads with the engagement workflow and links both documents.
- The guide documents one behaviour gap rather than changing code in this docs-only phase: `awsccr run --engagement` does not mask the scan (the UI does), so the guide says to run `awsccr mask` after a CLI scan.

### D-071 Updated tracker: 15 new checks, catalog rebuilt in place
- The user replaced the master tracker: 189 test cases, 44 services (was 174 / 43). New: ACM-03, WAF-03 and a new service "ECS (container)" (prefix ECS, regional, ECS-01..ECS-13). All 174 existing (service, title) keys matched, so no ID changed and nothing was retired; 78 existing rows moved down, which only changes `source_row` (the Excel reporter reads it from the catalog).
- The ECS rows (241-253) have no S. No. in the tracker; they are listed under tracker anomalies. Row 251's title starts with a non-breaking space; it is kept verbatim so (service, title) matching stays stable.
- ACM-03 (renewal within `acm_renewal_window_days`, default 30): flags certificates inside the window, already expired ones (overlaps ACM-01 by design, flag more), issued certificates with no expiry date, and any certificate whose managed renewal is FAILED regardless of expiry. Ineligibility for managed renewal is added to the reason.
- Affects: catalog, ACM-03.

### D-072 WAF-03 "WAFv2 is not in use" means WAF Classic still in use (user decision)
- WAF-01 already evaluates WAFv2 coverage, so WAF-03 reports every WAF Classic web ACL as vulnerable (migrate to WAFv2), with the resources it protects: regional tasks read `waf-regional` (ALBs and API Gateway stages via ListResourcesForWebACL), the global pass reads `waf` and matches CloudFront distributions whose `WebACLId` is a bare Classic ID. An ACL with no associations is still flagged. No Classic ACLs is NOT_APPLICABLE with a pointer to WAF-01. This supersedes D-047's "WAF Classic is not read" for WAF-03 only.
- One collector class per client (`WafClassicRegionalCollector`, `WafClassicGlobalCollector`) in `services/waf/collector.py`, which is where the policy and repro scanners look. A failed association lookup records an error and keeps the ACL flagged ("associations could not be read").
- moto does not implement WAF Classic: tests use collector fixtures. `waf` added to `GLOBAL_CLI` (global endpoint).
- Affects: WAF-03.

### D-073 ECS check definitions
- Task definition checks (ECS-01, 07-13) evaluate the newest ACTIVE revision of each family plus any revision a service is running; one resource per task definition with failing containers in `details`. If services cannot be read, an error is recorded and the latest revisions are still checked.
- Insecure defaults fail: missing `readonlyRootFilesystem`, missing `logConfiguration`, missing `user` (Linux: image default, usually root; Windows: may be ContainerAdministrator). `root`, `0` and `0:<gid>` count as root. A task definition with no `runtimePlatform` is treated as Linux.
- ECS-10 scans plain `environment` with `core.redact.scan_mapping` (sensitive key names or secret-looking values); only type, key and masked preview are stored. `secrets` references are compliant. `environmentFiles` (S3) are listed and noted for manual review, not read.
- ECS-06: `assignPublicIp == ENABLED` fails; services without awsvpc config pass. ECS-02: applies to REPLICA services on EC2 capacity (launch type EC2 or non-Fargate capacity providers); Fargate, EXTERNAL and DAEMON services are skipped. ECS-05: cluster `containerInsights` must be `enabled` or `enhanced`; INACTIVE (deleted) clusters are skipped with a note.
- Version baselines are not in the tracker and live in `config/checks.yaml`: `ecs_min_agent_version` 1.88.0 (ECS-03; update to the current agent release before each engagement), `ecs_fargate_min_platform_version` 1.4.0 and `ecs_fargate_min_windows_platform_version` 1.0.0 (ECS-04). LATEST or unset platform version passes; a missing agent version is flagged.
- Tests: moto for task definitions and clusters; fixtures for services (moto needs real subnets) and container instances (no agent versions).
- Affects: ECS-01..ECS-13.

### D-074 Post-process seams for the feature batch (diff, context, mutelist, Organizations, exposure, secrets)
- User picked roadmap items 1, 2, 3, 5, 6 and 10 (2026-10-30); plan in `~/.claude/plans/what-new-features-do-flickering-axolotl.md`. Built by parallel subagents on top of shared seams, so feature packages never edit `runner.py` or `output.py`.
- `core/postprocess.py`: steps registered with `@step(order)` run at the end of `execute()` while the collector cache is alive. They read collector data via `CollectorCache.cached()` / `Collector.peek()` and never call AWS. A failing step does not fail the run; it is recorded in `summary.json` `postprocess_errors`.
- `RunResult.artifacts` are written as `<name>.json` (+ `<name>.csv` with identity columns first and flat fields only) next to `summary.json`; `summary_extras` and `check_extras` add summary fields. Masking picks the new files up automatically (every `.json`/`.csv`).
- `Resource` gains optional `severity`, `severity_source`, `mute`; omitted from JSON when unset, so default output is unchanged. The CSV `severity` column shows the per-resource severity when set; CSV columns are unchanged.
- `PostOptions` carries optional `context.yaml` / `mutelist.yaml` paths: engagement root by default, `--context` / `--mutelist` on `awsccr run`. Absent files mean the feature is off.
- `reporting/runio.py` `load_run()` is a typed read-back of a run (raw or masked) for diff and UI use.

### D-075 Retest diff (`awsccr diff`)
- Compares two finished runs, raw or masked, resource by resource. The resource key is `resource_arn` when it is set, otherwise (account, region, type, id), always together with the check ID.
- Classes: NEW, REGRESSED, STILL_OPEN, FIXED, GONE, NOT_RETESTED.
  - GONE means vulnerable before and absent now (deleted or renamed).
  - NOT_RETESTED means the head run cannot vouch for the resource: the check is missing, disabled or ERROR in head; an automated check ended MANUAL_REVIEW; head recorded a task error for that account and region (even when the check status is VULNERABLE); or no head task covered that account and region.
  - Neither GONE nor NOT_RETESTED is ever counted as fixed (conservative).
  - A vulnerable result in head is always trusted. A compliant or absent result is trusted only when head is reliable.
- Scope differences (accounts, regions, disabled checks, check set) appear as warnings at the top of `retest.md`.
- Per-resource severity and `mute` are carried into the output.
- Output is `diff.json`, `diff.csv` (formula-safe) and `retest.md`:
  - With `--engagement` (latest vs previous run; `--masked` uses masked runs), written to `work/diffs/<base>__<head>/`.
  - Otherwise written to `<head>/diff_vs_<base>/`.
  - Existing output is never overwritten without `--force`.
- Masked tokens are stable across runs that share an engagement vault, so masked diffs match raw ones (tested).

### D-076 Optional client context for severity (`context.yaml`)
- Entirely optional (user requirement). With no file, output is byte-identical.
- The file has:
  - An environment label for the whole scan: production, staging, development, test or other.
  - An optional top-level `critical_data` value: true, false or auto.
  - Optional per-resource overrides, matched by glob on id, name or ARN.
- Derivation is conservative: production means critical data, development and test mean not critical, and staging, other or unset mean unknown. An explicit value beats the derived one, and a resource override beats the top-level value.
- Rows are selected only for TBD checks and only for vulnerable resources. A row applies only when every factor in its condition is known and matches:
  - Technical facts come from the check's `details["rating_condition"]` or from unambiguous details.
  - Business facts come from the context.
  - When several rows match, the highest severity wins. Otherwise the resource stays TBD.
- Check severity is the maximum of its resources' severities, and only when every vulnerable resource resolved; `severity_source` is `context`. `severity_overrides` in checks.yaml always win.
- 30 of the 46 TBD checks can be resolved this way. The other 16 need facts the tool does not have (privilege judgement, usage history, external logging, public codebase), so they always stay TBD. They are listed and reviewed in `tests/rating/test_context.py` (`UNPARSED`).
- The context file is validated before any AWS call; an invalid file is a usage error. `engagement new` does not create one. Example: `config/context.example.yaml`.

### D-077 Accepted-risk mutelist (`mutelist.yaml`)
- Optional. Each entry has check (ID or `*`), resource glob, accounts, regions, reason, approved_by and expires; reason, approved_by and expires are required.
- Blanket entries (`*` check with `*` resource), unknown check IDs, unknown keys and bad dates are rejected before any AWS call.
- A matching **vulnerable** resource gets a `mute` annotation. Compliant resources are never muted, and statuses never change: the check stays VULNERABLE (conservative).
- Expired entries mute nothing. The summary `mutelist` block lists active, expired and unused entries plus the file hash. Per-check summary fields are `resources_muted` and `fully_muted`.
- Excel "Affected Resources" shows `(accepted risk until <date>)`.
- AI triage skips fully-muted checks unless `--include-muted` is given. `./ccr checks` marks them MUTED.
- Masking: the masked copy keeps only the entry index and expiry. `reason` and `approved_by` (which may name a person) and the mutelist globs are dropped, and `verify` enforces this.

### D-079 Internet exposure inventory (`exposure.json` / `exposure.csv`)
- A post-process step (`shared/exposure.py`, order 80) lists internet-reachable assets using only collector data the run's checks already fetched (`CollectorCache.cached` + `Collector.peek`). It never calls AWS and never creates collectors.
- Sources:
  - Public and Elastic IPs (EC2 instances, network interfaces)
  - Internet-facing ELB/ALB/NLB, CloudFront, API Gateway except private-only, and Lambda URLs with their AuthType
  - Public buckets, EBS snapshots, AMIs and RDS snapshots
  - Public RDS, Redshift, EMR and MQ
  - EKS public endpoints and ECS assignPublicIp
- Each asset has an endpoint, open ports (from security groups open to 0.0.0.0/0 or ::/0, or "unknown" when the groups were not collected) and related check IDs. The summary gets `exposure = {total, by_type, not_collected, errors}`.
- Coverage is conservative. Every source not fetched for an account and region is listed in `not_collected` with a reason, and every failed fetch is listed in `errors`. A partial or IAM-only scan therefore never reads as "nothing exposed". Per-resource gaps are counted, not named, so masking stays complete.
- Elastic IPs: `Ec2Collector.addresses()` (DescribeAddresses) was added to the code and the policy, but no check calls it yet, so `ec2_addresses` shows as `not_collected`. Attached Elastic IPs are still found through instance and interface data. Unattached ones need a future tracker check.
- Not covered yet: Neptune, DocumentDB, OpenSearch, SageMaker, Global Accelerator, Lightsail, VPC endpoints, and resource-policy exposure (SNS, SQS, KMS, ECR, SES; other checks cover those).
- Masking: `endpoint` and `endpoints` were added to `NAME_KEYS`, and `.aws` to the host pattern. This also masks Lambda URL hosts in LAMBDA-01 output.

### D-078 AWS Organizations targets (extends PLAN §3 Accounts)
- **Config.** A target may be `{name, organization: {...}}`. It needs org-reader credentials, given as `profile`, or as `source_profile` + `role_arn` with optional `reader_external_id` and `mfa_serial`. Other keys:
  - `member_role_name`
  - `external_id`: the ExternalId for the **member** role
  - `include_accounts` / `exclude_accounts`
  - `include_management` (default true)
  - `Target.from_dict` stays strict.
- **Enumeration.** `DescribeOrganization` + `ListAccounts` from the reader, through the read-only wrappers.
  - Only ACTIVE accounts are scanned; SUSPENDED and closing accounts are SKIPPED with their state.
  - E-mail addresses are never kept.
  - Not in an organization, or not the management / delegated-admin account, is a clear error.
- **Member sessions.** The tool assumes `role/<member_role_name>` from the reader session (role chaining, at most 3600 s).
  - Credentials refresh automatically before they expire, and MFA is asked only for the reader.
  - The assumed account must match the target account.
  - The reader's own account reuses the reader credentials.
  - Accounts are opened in a pool of 4.
- **Failures never read as clean.** A failed assume, an included account that is not in the organization, or an unreadable organization each becomes an account with `status: ERROR` in `run.accounts` and in `summary.json` `accounts_status` (per-account check-status counts, failed and skipped accounts, totals).
  - The other accounts still run.
  - `awsccr run` exits 1 when any account failed; output is still written.
  - If no account can be opened at all, it is a usage error.
- An organization account already covered by another target is skipped ("already scanned by target X"). Plain targets behave exactly as before.
- **Policy.** `organizations:DescribeOrganization` and `ListAccounts` are in the generated policy; only the reader needs them. `iam-policy/member-role-stackset.example.yaml` documents the member role. It is documentation only and is never deployed by the tool.
- **Limitation.** If the reader is an assumed role with MFA, its own session is not refreshed. Member re-assumes after the reader expires are then reported as ERROR.
- No org-level checks (SCPs, delegated admins) in this batch; they need tracker rows first. The web UI is package G.

### D-080 Web UI for the feature batch
- **Access, Organization method.**
  - The account list confirmed on the page is what gets scanned. Unticked accounts are added to `exclude_accounts` and show as SKIPPED.
  - With no include list, the include list becomes the accounts confirmed on the page. An account that joins the organization later is not scanned without confirmation. An account that leaves the organization becomes ERROR.
  - The scan reuses the reader session opened on the Access page, so MFA is asked once.
  - Plain and organization access both go through `expand_targets`.
- **Engagement meta.** The non-secret organization scope is saved: method, profile, role ARN, MFA serial, organization ID, member role, include_management and the confirmed accounts. Both ExternalIds are left out. Organization connections are refused by `./ccr rerun` and are not offered evidence capture, because those commands would run as the reader account only.
- **Optional config editors (Scope).** `context.yaml` and `mutelist.yaml` are validated on save, with errors shown inline. Saving empty or comment-only content turns the feature off: an existing file is renamed to `<name>.yaml.off-<UTC>` and never deleted, and no file is created if there was none. The reason is that an empty file means "on with nothing in it" to the loaders.
- **Results.**
  - Failed accounts are shown in an alert and an accounts table.
  - An account filter uses per-task counts and shows the worst status among that account's tasks.
  - The run details show the context, mutelist and exposure summaries, with a "partial" tag on the exposure inventory when anything was not collected.
  - The check detail shows per-resource severity and its source, plus "MUTED until" with reason and approver. These come from the raw run and appear in the local UI only; the masked copy drops them.
- **Exposure page** (`/e/{slug}/exposure`) and **Compare page** (`/e/{slug}/compare`). Compare works on raw runs. Its default is previous vs latest, and picking the same run twice is refused. Diff output is written once to `work/diffs/<base>__<head>/` and reused afterwards, never overwritten.

### D-081 IAM privilege-escalation and least-privilege analysis (`iam_analysis.json` / `.csv`)
- A run-level analysis report (post-process step order 70), not new catalog checks: new check IDs need tracker rows, and the user deferred tracker work. Specific findings can later become checks through the tracker.
- Built only from the cached GetAccountAuthorizationDetails result (memo `auth_details`), with no AWS calls. If IAM was not scanned or its data was not fetched, that appears in `not_collected`; a failed fetch appears in `errors`.
- Every user (including policies inherited from groups) and every role is analysed. Service-linked roles are skipped but counted. Categories:
  - `full_admin`: same test as IAM-06; for an admin it replaces all other categories.
  - `privilege_escalation`: 25 named rules in a reviewable table (`PRIVESC_RULES`, Rhino Security methods).
  - `data_exfiltration`, `resource_exposure`, `credentials_exposure`, `infrastructure_modification`: only on `*`.
- Conservative evaluation:
  - Allow+NotAction allows everything not listed, and NotResource counts as all resources.
  - A Deny cancels a grant only when it is unconditional, on `*`, and covers the action.
  - Conditions are ignored for granting but flagged as `conditional`.
  - ARNs that name every resource of a type count as `*`.
  - Managed policies whose document was not returned are listed as unevaluated.
- Not evaluated, and stated in `limitations`: permission boundaries, SCPs, RCPs, session policies and resource policies.
- `severity_hint` is advisory (High for privilege escalation via unscoped PassRole) and is never written to the tracker.
- Masking also collects names from the report's `principals` and `admins` lists. AWS-managed policy names stay readable.

### D-082 Attack paths / toxic combinations (`attack_paths.json` / `.csv`)
- A post-process step (order 90) joins the exposure inventory (D-079), the IAM analysis (D-081, read from `run.artifacts`), check results and cached collector data into paths. The paths are defined in a reviewable data table (`RULES`, `CONDITIONS`, `ENTRY_KINDS` in `shared/attack_paths.py`). There are 17 rules. Examples:
  - Critical: public EC2 + IMDSv1 + admin or escalating role; Lambda URL with AuthType NONE + privileged role; console user without MFA (IAM-04) + admin or escalation; externally assumable role without ExternalId/MFA (IAM-10) + admin or escalation.
  - High: public data store that is unencrypted or has an open security group; public unencrypted snapshot or AMI; ECS service with a public IP + privileged role or container; public EKS endpoint + admin node group; public EC2 with secrets in user data.
- Resources are joined by ARN, otherwise by (account, region, type, id). Join keys were verified against each referenced check: RDS joins by ARN, CT-09 by `details.s3_bucket`, EKS-05 by `details.cluster`, ECS by task definition ARN, and EC2 by instance profile → role from the IAM authorization details.
- Conservative choices:
  - Muted resources still take part, and their paths are marked `includes_accepted_risk`.
  - Missing inputs are always listed in `not_evaluated`, per rule, account and region.
  - A missing `MetadataOptions` block counts as IMDSv1 allowed.
  - Any vulnerable RDS-10, REDSHIFT-01 or EMR-02 result counts as weak encryption.
  - A public data store with internet-open ports in the exposure inventory matches the open-SG rule even without an RDS-02 or REDSHIFT-03 hit.
- One choice that flags less, reviewed and accepted: an instance with `HttpEndpoint=disabled` is not IMDS-reachable, because there is no metadata service.
- Severities are advisory, not catalog ratings, and are never written to the tracker. Steps are in the JSON only. Masking also collects names from steps, so narratives are fully tokenised.
- UI: an Attack paths tab (`/e/{slug}/attack-paths`) with a server-rendered SVG chain per path (no JS libraries), a "Partial analysis" notice and a Not evaluated section.

### D-083 HTML executive report (`awsccr report-html`, Downloads button)
- Renders one self-contained HTML file per scan from the **raw** run, so it carries real identifiers like the Excel export.
  - Jinja with autoescape and StrictUndefined; inline CSS and SVG; no JavaScript; no external resources (enforced by a test).
  - PDF comes from the browser's Print → Save as PDF, using A4 print CSS. There is no PDF dependency.
  - `jinja2` moves to the core dependencies.
- Sections:
  - cover
  - executive summary (generated sentences, KPI tiles, status donut, severity bars)
  - top risks (attack paths, then reported vulnerable checks)
  - service × severity heatmap
  - exposure and IAM summaries
  - accepted risks
  - coverage and limitations
  - appendix with methodology and provenance
- Conservative choices:
  - `report: false` checks are left out of the findings and listed in the appendix.
  - TBD shows as "Severity to be confirmed" with its possible ratings, and is never sorted to the bottom.
  - Fully muted checks stay in the findings, tagged as accepted risk.
  - Missing artifacts read "not available for this scan", never clean.
  - Every coverage gap is listed: errors, unscanned accounts, skipped regions, uncollected sources, unevaluated rules.
- Light theme by default because it is a client deliverable; a dark variant applies on screen only. Every severity colour is paired with a text label.
- Output: `<run>/executive_report.html`, or `exports/executive_report_<ts>.html` with `--engagement` or the UI. No overwrite without `--force`; the UI regenerates in place. The inline view is sandboxed with a CSP.

### D-084 Command log and AWS call log
- **Command log.** Each `awsccr` command adds one JSON line, and so does each web UI form action.
  - Fields: start and end time, duration, `source` (`cli` or `web`), command, cwd, user, host, tool version, git commit, and exit code or error.
  - Values of sensitive flags are written as `***`. This covers any flag whose name contains secret, token, password, external-id, mfa, key or credential.
  - Web actions record only the route and the HTTP status, never form values, because the Access form carries credentials.
  - Background scan, AI and evidence jobs add one completion entry each.
  - Location: `<engagement>/runs/command_log.jsonl` when the command names an engagement, otherwise `output/command_log.jsonl` (`$AWSCCR_COMMAND_LOG` overrides the folder).
  - It lives in the private `runs/` folder, **not** `work/`, because the log holds raw paths, profile names and role ARNs, and agents can read `work/`.
  - A failed write only logs a warning. It never fails the command.
- **AWS call log.** `call` and `iter_pages` record every attempt in a run's `api_calls.json`.
  - Fields: timestamp, account, region, service, operation, `read_only`, page count, outcome (`ok`, the AWS error code, or `refused` for a non read-only operation blocked before sending) and duration.
  - Request parameters and responses are never logged.
  - `api_calls_summary.csv` rolls the calls up per account, region and operation.
  - `summary.json` gains `api_calls`: total, errors, refused, `mutating_calls_sent` (always 0 by construction, kept as evidence) and not_logged (cap 200,000).
  - The log holds every call the process made since the previous run, so the pre-scan identity, region and Organizations calls are included.
  - Two scans running at once in one web server would share entries. This is conservative, because nothing is lost.
- Both API call files stay with the raw run and are **left out of the masked copy**, since agents do not need them.
- Web job progress is saved as `scan.log` in the run directory. AI and evidence jobs save theirs as `runs/<kind>-<UTC>.log`.
- `scripts/*.py` are developer tools that never touch AWS or engagements, so they are not logged.
- UI: a **Results → API calls** tab (`/e/{slug}/api-calls`) shows the totals from `summary.json`, a per-operation roll-up (failed first, then by total time), the 10 slowest calls, an Errors only filter and download links. A scan from before D-084 shows "no API call log", never an empty clean table.

### D-085 Faster IAM collection and live scan progress
- **Problem.** `GetAccountAuthorizationDetails` with the `AWSManagedPolicy` filter returns every AWS-managed policy (1,300+, all versions). On a small test account it took 151 s, and every IAM check waited on it.
- **Change.** The IAM collector asks for users, roles, groups and customer-managed policies only. It then fetches only the AWS-managed policies attached to a user, group or role:
  - one `ListPolicies` (`Scope=AWS`, `OnlyAttached=True`) for the default version IDs;
  - then one `GetPolicyVersion` per attached policy;
  - `GetPolicy` only for an attached policy missing from that list.
- **Why it is safe.** Checks, IAM analysis and attack paths read policy documents only through attachments (`AuthorizationDetails._managed`), so unattached AWS policies were never used.
- **Conservative fallback.** If `ListPolicies` or `GetPolicyVersion` is denied (an older audit policy at the client), the collector falls back to the full fetch. A permission gap never leaves a policy document empty, because empty would read as "no permissions" and so as clean. Other errors propagate and become ERROR.
- **Audit policy.** Three read-only actions added: `iam:ListPolicies`, `iam:GetPolicy`, `iam:GetPolicyVersion` (183 actions).
- **Progress.** The runner reports each task as it finishes (`as_completed`), not in plan order, so one slow task no longer makes the scan look stuck. Results are still gathered in plan order, so the output is unchanged and deterministic.

### D-086 "Latest scan" is ordered by timestamp
- **Bug.** `Engagement.runs()` sorted run folders by full path, `runs/<client>/<UTC>`. If the client name was edited between scans, the client folder changed, and an older scan could sort last and be treated as "latest". This affected the Results default, the API calls tab, mask, the reports and `diff --engagement`. It was found during the UI trial.
- **Fix.** Runs are ordered by the UTC timestamp folder name, with the path breaking ties.

### D-087 Inventory tab (resources discovered, per service)
- **Results → Inventory** (`/e/{slug}/inventory`) lists every resource the checks evaluated. It is built from the run's `all_resources.json` files only (`reporting/inventory.py`), so it makes no AWS calls and works on older scans.
- A resource is keyed by service, account, region, type and ARN (or ID, then name), and is shown once with every check that evaluated it. Checks that flagged it are shown red, others green.
- **Coverage stays visible.** A service with checks that ended in ERROR is flagged ("Partial inventory", plus per-service coverage), because its resources may be missing. Only what the checks collected is listed; this is not a full account inventory.
- Filters: service, account (when there are several), text search on name, ID, ARN or type, and "With a finding only". The page renders up to 2,000 rows. **Download CSV** (`/e/{slug}/inventory.csv`) exports every row matching the current filters, through the CSV injection guard. It holds real identifiers, like the other raw-run exports.

### D-088 Attack catalog from public sources (step 1: research and coverage only)
- `data/attack_catalog.yaml` consolidates 130 AWS attack techniques and 18 attack chains from 25 public sources: MITRE ATT&CK IaaS, Stratus Red Team, Hacking the Cloud, pathfinding.cloud, Rhino privesc research and Pacu, CloudGoat, IAM Vulnerable, the public AWS customer-incident list, and threat research from AWS CIRT, Datadog, Sysdig, Unit 42, Permiso, Invictus, Wiz and Horizon3. It is cross-checked against PMapper, Cloudsplaining and Prowler.
- **Fields per entry:** stable ID (`ATK-<tactic>-NNN`, never reused), MITRE IDs, preconditions, read-only data needed (`have` / `new`), how the attack would be seen, prevention, coverage and sources.
- **Coverage states:** covered | partial | rule_only | needs_data | out_of_scope. `partial` was added to the planned states so partial coverage is never claimed as covered.
  - The mapping is by hand against checks, attack-path rules (`ap:`) and IAM rules (`iam:`).
  - `have` is computed from the API calls the code makes (policy generator static scan), including calls whose data an existing call already returns (e.g. `iam:GetRole` via `GetAccountAuthorizationDetails`).
- `docs/ATTACK_COVERAGE.md` is generated by `scripts/attack_coverage.py`. `tests/test_attack_catalog.py` guards:
  - schema, unique IDs, and valid states;
  - every ref is a real check or rule;
  - chain steps are catalog IDs;
  - no planned data reads (GetObject, GetSecretValue, ...);
  - the report is current.
- **Sourcing rules:**
  - Facts only, paraphrased with links; no copied text.
  - Hacking the Cloud is CC BY-NC-SA, so facts only. PMapper is AGPL, so no code reused. MITRE is attributed.
  - Sources seen only second-hand are marked unverified. GuardDuty finding names and Pacu module names in the research were from memory and must be confirmed before use in rules.
- **No third-party attack scripts or tools are ever run against an account.** Detections are our own read-only logic over collected data, citing the source technique.
- **Optional read-only attack pass (proposed, not built).**
  - What it is: a separate collection pass for data no check fetches (the "needs data" table in the coverage report, e.g. OIDC/SAML providers, Cognito, Bedrock logging, SSM managed instances, Organizations SCPs, Roles Anywhere, Backup vault lock).
  - How it collects: its own collector methods through `aws_helpers.call` / `paginate`, so the read-only and data-access denylists apply. It is covered by `gen-policy` and is off unless enabled.
  - Why: it extends D-074, under which post-process steps never call AWS. It is outside the tracker because it adds no checks; results are reports, as in D-081 and D-082.
  - Each batch is approved by the user before it is built.
- **Status:** step 1 stops here for the user's review of the catalog and its coverage mapping.
- **Research round 2** (requested by the user, e.g. HackTricks):
  - **New sources:** HackTricks Cloud AWS, InternalAllTheThings (PayloadsAllTheThings) AWS, SigmaHQ AWS CloudTrail rules, Elastic AWS detection rules, and the AWS GuardDuty finding-type documentation.
  - **Additions:** 74 techniques; 108 existing entries gained sources, CloudTrail visibility and incidents.
  - **Verified reference lists:** GuardDuty finding types (128) and Pacu module names (76) are recorded as `guardduty_finding_types_verified` and `pacu_modules_verified`. A test enforces that every per-entry `guardduty` name is on the verified list.
  - **Weak references fixed:** the Datadog "persist" article, Invictus DangerDev and the exact Wiz SES article were fetched directly; Wiz threats now points at /all-techniques.
  - **Licences:** HackTricks lists commercial use as an exception that needs the author's permission, so it is facts and ideas only, never text. Sigma rules are DRL 1.1 (attribution if rules are reused); Elastic rules are Elastic License 2.0 (facts only).
  - **Not finished:** the agent was stopped at the 40-minute cut-off agreed with the user. CloudFox, ScoutSuite and Steampipe, the IR playbooks, the vulnerable labs (flaws, AWSGoat, Sadcloud, DVCA) and further threat research were not reached; they are a follow-up.

### D-089 Attack batch 1, group A: IAM escalation and credential rules from the catalog
- **New IAM rules:** 21 privilege-escalation rules in `PRIVESC_RULES`. Plus 4 per-rule findings in a new `ATTACK_RULES` table, evaluated the same way: Windows password data, credential-vending APIs, EC2 instance export and CloudShell.
  - Sources are pathfinding.cloud, HackTricks (facts only), CloudGoat, Stratus Red Team, Sigma and Elastic.
  - They cover: service-specific credentials, SSH key upload, PassRole via launch templates/Auto Scaling/Spot, Lambda role swap, event-source hijack, CodeBuild StartBuild override, CloudFormation UpdateStack/change sets, PassRole into SageMaker jobs, Glue jobs, Step Functions, Scheduler/Pipes/EventBridge targets, CodePipeline, SSM Automation and less common compute, CodeDeploy deployments, ECS ExecuteCommand, EC2 Instance Connect, instance-profile swap, permissions-boundary removal, KMS policy rewrite/grants and Cognito SetIdentityPoolRoles.
- **Catalog IDs on findings.** Each finding carries `attack_catalog_ids`, looked up at run time from the catalog's `coverage.refs` (`shared/attack_catalog.py`). The catalog stays the single source of truth; no technique ID is hard-coded.
- **Conservative and noisier by design.** Rules check that the principal holds the actions, not that a privileged target exists (unchanged limitation of D-081). Common CI permissions such as `codebuild:StartBuild` will now be reported, at Medium.
- **Coverage effect:** 23 catalog entries moved to covered or partial. Where the "who can" part is analysed but the target inventory needs new data (Step Functions, Scheduler, CodePipeline, SSM Automation, CodeDeploy, EC2 Instance Connect, Bedrock agents, Cognito), the entry is `partial` with a note.
- **Tests:** every rule fires on one action per group and not when any group is missing; findings carry catalog IDs; the catalog refs check includes the new tables.


### D-090 Attack batch 1, group D: trust and configuration signals
- **What:** a post-process step `shared/attack_signals.py` (order 85, after exposure and before attack paths) writes `attack_signals.json` / `.csv` and `summary.json["attack_signals"]`. One row per (resource, signal) with identity keys, `signal`, advisory `severity_hint`, `reason`, `evidence` (JSON only, no secret values), `attack_catalog_ids` (from `sig:<signal>` refs in the catalog) and `related_check_ids`. A new "Attack signals" result tab shows it.
- **Signals:**
  - `oidc_trust_without_sub`: OIDC web-identity trust with no positive `<host>:sub` condition, or only unpinned values. GitHub Critical (missing `aud` noted in evidence as a Medium detail), other providers and public IdPs (accounts.google.com, ...) High.
  - `cognito_trust_without_aud`: Cognito trust without an `aud` condition Critical; `aud` but no `amr` Medium (CVE-2024-28056).
  - `wildcard_trust_principal`: `Principal: "*"` or `{"AWS": "*"}`; Critical without, Medium (review) with an org/account/source/ExternalId condition. Related IAM-10.
  - `imds_hop_limit`: metadata endpoint on and PUT hop limit > 1; Medium, High when the instance role is admin or can escalate (IAM analysis). Related EC2-04.
  - `external_lambda_layer`: layer from another account; Medium. Related LAMBDA-03 (code signing also covers layers).
  - `cloudfront_s3_origin_not_owned`: S3 origin bucket not in the account's bucket list; Medium. Related CF-06 (same S3 origin); R53-03 not linked because it is about DNS records, not origins.
- **Conservative choices (flag more):**
  - A sub value pins only if its first identifying part (after claim words such as `repo:`, `project_path:`, `org/`, `system:serviceaccount:`) is a literal without wildcards; one broad value in a list flags the statement.
  - Only positive operators (StringEquals/StringLike/IgnoreCase/Arn*, plain or `ForAnyValue:`) restrict; `IfExists`, `ForAllValues:` and negated operators do not. Condition keys compare case-insensitively.
  - Stopped instances are included (they can be started); AWS-published layers and buckets owned by another scanned account are still flagged, with the fact in evidence.
  - Service-linked roles and service-principal trusts are skipped; Deny statements are not credited.
  - A GitHub trust with a pinned sub but no `aud` is not reported (sub is the boundary); the `aud` gap is only evidence on flagged rows.
- **Coverage gaps are explicit:** sources not fetched (`iam_authorization_details`, `ec2_instances`, `lambda_functions`, `cloudfront_distributions`, `s3_buckets`) go to `not_collected`, failed fetches to `errors`, reusing the exposure `Inventory` (new `Inventory.fetch_from` for the IAM collector chosen by `auth_collector`). Without IAM data the IMDS row stays Medium with a note. Without the bucket list the CloudFront signal is not evaluated (listed as not collected).
- **Limitations:** listed in the artifact: no SCP/RCP/boundary evaluation of trusts, heuristic subject pinning, bucket existence not probed, AMIs not covered.
- **Catalog:** ATK-IA-005, ATK-PE-020, ATK-IA-007, ATK-CA-017 and ATK-PE-018 covered. ATK-IA-006, ATK-CH-007, ATK-IA-009, ATK-EX-006 and ATK-IA-012 partial, with notes. ATK-PE-018 (hidden admin via NotAction/NotResource) needed no code change: a new test shows `NotAction ["s3:*"]` on `*` yields escalation findings and the service-wildcard finding.

### D-091 Attack batch 1, group C: multi-hop role chains
- **What:** a pure module `shared/role_graph.py` builds a role-assumption graph per account from the cached `GetAccountAuthorizationDetails` and the IAM analysis (D-081), and `chains(details, analysis)` returns the shortest chain per (start, target) to a role that is an administrator or can escalate. The IAM analysis step writes them as a top-level `role_chains` list in `iam_analysis.json` (start, start_kind, start_label, target, target_label, target_capability `admin|escalation`, length, conditional, path_text, hops with `from`, `to`, `via` `exact|account_root|wildcard|federated|service`, `conditional`, `condition_keys`, `identity_policy`, `assumes_external_policy`, `trusted_principal`), plus `role_chain_max_depth` and `summary.json["iam_analysis"]["role_chains"]` (count). `iam_analysis.Evaluator` gained `allows(action, resource)` and `denied(action)` (same Condition/Deny semantics as `grant`) and `Statement.matches_resource`; no other policy evaluation was re-implemented.
- **Nodes:** the account's users and non-service-linked roles (ARNs), plus `account:<id>` (another account in a trust, by root, bare id or one of its principals), `federated:<provider>`, `service:<name>` and `*`.
- **Edge semantics (P -> R):**
  - The trust policy must allow P for `sts:AssumeRole` (federated and `*` also `AssumeRoleWithWebIdentity` / `AssumeRoleWithSAML`).
  - Same account, trust names P's exact ARN (also its `assumed-role` session ARN or unique ID): edge without an identity policy (AWS resource-policy rule for the same account).
  - Same account, trust names the account root or bare account id: P's identity policies must allow `sts:AssumeRole` on R's ARN (exact, wildcard such as `arn:aws:iam::*:role/*`, `*`, NotResource honoured).
  - Trust `*` (or `{"AWS": "*"}`, or Allow + NotPrincipal): an edge from `*` and from every same-account principal without an identity policy (the trust alone grants it; flag more).
  - External nodes: only the trust is checked; the hop is marked `assumes_external_policy`.
  - An unconditional Deny of `sts:AssumeRole` on `*` in P's identity policies removes P's edges, even for exact-ARN trusts.
- **Conservative choices (flag more):** trust Conditions never remove an edge (hop `conditional`, keys listed; an identity grant whose statements are all conditional also marks the hop conditional). Only an unconditional trust Deny naming P (exact ARN, unique ID, `*`, or for external accounts the root/id) removes an edge; conditional Denies, NotPrincipal Denies and a Deny of the own account root are ignored. Service principals are graph nodes but never chain starts (the workload rule covers them).
- **Search:** BFS from every non-admin start, max depth `MAX_DEPTH = 4` hops, cycle-safe, shortest chain per (start, target). Admin roles are not expanded further (they can already do anything); escalation-only roles are.
- **Attack paths (D-082 rules added, existing rules unchanged):**
  - `role_chain_to_admin` (entry: in-account user or role, not admin, with a chain of >= 1 hop): Medium, raised to High when the start is a user with a vulnerable IAM-08 (old key) or IAM-04 (console without MFA) result; those results are added as weakness steps. One path per start: the best chain (admin target first, then shortest, unconditional), with "and N other privileged role(s)".
  - `cross_account_chain_to_admin` (entry: `account:<id>`, `*` or `federated:` start): only chains of length >= 2, so the one-hop case stays with `iam_cross_account_privileged` and the trust signals (D-090). High, Critical when the start is `*` (with or without conditions) or a federated provider whose first hop is unconditional.
  - `workload_role_chain_to_admin` (entry: public EC2, unauthenticated Lambda URL or public ECS service, new union entry kind `exposed_workload`): the entry's role is not an admin itself but has a chain; High. A role that is directly admin is left to the existing rules.
  - `Hit.severity` lets a condition raise the rule's base severity for one path; the `rules` table keeps the base severity. Missing IAM data puts all three rules under `not_evaluated` (input `iam`; ECS role resolution adds `collector:ecs_task_definition`).
  - The severity raise for weak users uses IAM-04/IAM-08 only when those checks ran; they are not listed as inputs, so a run without them may under-rate (not miss) a chain path.
- **Web and report:** the Attack paths tab renders the new rules generically and adds a "Role chains" table (first 200, rest in `iam_analysis.json`). The executive report lists paths generically; no change. Masking collects names from `role_chains` (`_client_parts`).
- **Limitations:** SCPs, RCPs, permission boundaries and session policies are not evaluated; other accounts' policies are unknown (an `account:<id>` start is not expanded into that account even when it is also scanned); chains longer than 4 hops are not found; trust Conditions are not evaluated; role-chaining session limits (1 hour) are not modelled.
- **Catalog:** ATK-PE-008 covered. ATK-LM-003, ATK-CH-007, ATK-CH-016 partial (refs added, notes updated); ATK-LM-002 moved from needs_data to partial (member-account view only). ATK-PS-007 (role chain juggling) stays out_of_scope (runtime).

- Lead review: a `*` start is Critical only when its first hop is unconditional (same as federated); with a restricting condition such as `aws:PrincipalOrgID` it stays High, consistent with the D-090 `wildcard_trust_principal` signal.

### D-092 Attack batch 1, group B: defense evasion and detection posture
- **Who can blind you (IAM analysis, D-081):** new category `defense_evasion` (label "Defense evasion (can disable logging or detection)" in the executive report) with eight per-principal rules in `ATTACK_RULES`, each one group of alternatives (any one allowed action fires; scoped grants rate Medium):
  - `cloudtrail_tamper` High: cloudtrail StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors, PutInsightSelectors, DeleteEventDataStore, UpdateEventDataStore.
  - `guardduty_tamper` High: guardduty DeleteDetector, UpdateDetector, DisassociateFromAdministratorAccount, DisassociateFromMasterAccount, CreateIPSet, UpdateIPSet, CreateFilter, UpdateFilter, DeletePublishingDestination, UpdateMalwareScanSettings.
  - `config_tamper` Medium: config StopConfigurationRecorder, DeleteConfigurationRecorder, DeleteDeliveryChannel, DeleteConfigRule, PutConfigurationRecorder.
  - `securityhub_tamper` Medium: securityhub DisableSecurityHub, BatchDisableStandards, DisableImportFindingsForProduct, BatchUpdateFindings, DeleteInsight.
  - `network_log_tamper` Medium: ec2:DeleteFlowLogs, route53resolver DeleteResolverQueryLogConfig, DisassociateResolverQueryLogConfig.
  - `alarm_log_tamper` Medium: logs DeleteLogGroup, DeleteLogStream, PutRetentionPolicy, DeleteMetricFilter, DeleteSubscriptionFilter; cloudwatch DeleteAlarms, DisableAlarmActions; events DeleteRule, DisableRule.
  - `detection_service_tamper` Medium: access-analyzer:DeleteAnalyzer, detective:DeleteGraph, inspector2:Disable, macie2:DisableMacie, wafv2:DeleteLoggingConfiguration, bedrock:DeleteModelInvocationLoggingConfiguration, ec2:DisableEbsEncryptionByDefault.
  - `leave_organization` High: organizations:LeaveOrganization.
  - References: Stratus Red Team defense-evasion pages (cloudtrail-stop, vpc-remove-flow-logs, organizations-leave), the Sigma AWS rules and Elastic detection-rules repos. Full administrators keep only `full_admin` (no duplicates). The `rules` table in `iam_analysis.json` now also lists `ATTACK_RULES` (group A rules were missing from it).
- **Detection posture (`shared/detection.py`, pure, no AWS):** from `run.outcomes`, per (account, region) and an account-level view used for paths in region `global`:
  - `cloudtrail` logged | not_logged | unknown. Regional: the `cloudtrail-region-coverage` resource of CT-04 or IAM-17 (same shared logic): compliant -> logged (even when another call errored); non-compliant in a result without errors -> not_logged; non-compliant with errors -> unknown. Fallback CT-10 (per trail, clean result): no trail, or no trail applying to the region (home or multi-region) records management events -> not_logged; a compliant trail alone stays unknown (CT-10 does not read IsLogging). Account level: CT-02 (`cloudtrail-global-service-events`), same rules, same CT-10 fallback.
  - `cloudtrail_data_events` (CT-08): not_logged when CloudTrail is not_logged or no applying trail has a data selector (clean result); logged only when an applying trail has one and CloudTrail is logged; else unknown.
  - `guardduty` / `security_hub` / `config` (GUARDDUTY-01 / SECHUB-01 / CONFIG-01, per region): any vulnerable resource -> off; resources all compliant and no error -> on; errors, ERROR status or no resources -> unknown. Account level: off when any scanned region is off (an attacker can work there), on only when every scanned region is on, else unknown.
  - `alerting` (CW-02, CW-03 CIS CloudTrail alarms with a subscribed SNS topic): some when either is compliant; none only when both ran and both are vulnerable; else unknown. Account level: some if any region has some, none if all regions none. CW-01 (any alarm) is not counted: it says nothing about attacks.
  - `flow_logs` (VPC-02): on (every VPC), off (any VPC without), not_applicable (no VPC, clean), unknown.
- **Attack paths (D-082):** every path gets `attack_catalog_ids` (from `ids_for("ap:<rule>")`, list, JSON) and `attack_catalog_ids_text` (joined, CSV), `undetected`, `detection_unknown` (both flat, CSV) and a `detection` block (`scope` region|account, `posture`, `seen_by`, `undetected`, `detection_unknown`, `summary`). `undetected` = CloudTrail not_logged, or GuardDuty off and alerting none. `detection_unknown` = not undetected and not provably visible (visible = CloudTrail logged and GuardDuty on or alerting some). `seen_by` reads each technique's catalog `visibility` (CloudTrail management or data events) and `guardduty` finding types and adds the local state, e.g. "GuardDuty UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS (GuardDuty off in this region)"; a path with no technique still lists CloudTrail management events. Wording never claims detection: "Likely unnoticed", "Detection unknown", "Would be visible to ... (if someone reviews them)". Within a severity, undetected paths sort first, then unknown, then visible. The artifact adds `undetected`, `detection_unknown` and `detection_posture` (one row per account plus region); `summary.json["attack_paths"]` adds `undetected` and `detection_unknown`.
- **Choice to review:** the CSV column for technique IDs is `attack_catalog_ids_text` (the JSON keeps `attack_catalog_ids` as a list, same convention as `related_check_ids` / `related_checks` and the IAM findings), because the generic artifact writer puts only flat values in CSVs.
- **Web and report:** the Attack paths tab shows a "Likely unnoticed" (red) or "Detection unknown" (amber) badge per path, a "Would anyone notice?" block with the summary, `seen_by` and the technique IDs, and KPIs for the two counts. The executive report tags undetected / unknown paths (cards and table), shows the summary on cards, sorts undetected first within a severity and appends one sentence with the count to the attack-path bullet (bullets stay 3 to 5); older scans without detection data get no sentence.
- **Limitations:** posture is configuration from this run's checks, not live telemetry or alert routing (an alarm or a GuardDuty finding still needs someone to act). An organization trail or a delegated GuardDuty administrator in another account counts only when the scanned account's own checks see it (an org trail usually appears in DescribeTrails; delegated GuardDuty member detectors do too), otherwise the place reads unknown or not_logged. Techniques visible only in data events (anonymous S3 reads) still use the management-event rule for `undetected`; `seen_by` names data events and their state. Security Hub, Config and flow logs are shown but do not decide `undetected`.
- **Catalog:** ATK-DE-012 covered (EC2-02 + `iam:detection_service_tamper`). Partial with notes: ATK-DE-001 (event data stores, trail-bucket lifecycle, SCPs need data), ATK-DE-002 (GuardDuty IP sets, filters, features, Detective need data), ATK-DE-003 (resolver logging only for VPCs with private zones), ATK-DE-004 (needs_data -> partial; SCP needs Organizations data), ATK-DE-005 (GUARDDUTY-01, SECHUB-01, CONFIG-01 added; region opt-in needs data), ATK-DE-009 (needs_data -> partial; invocation logging state needs Bedrock data), ATK-DE-011 (log retention not checked). ATK-DE-010 (WAF/Network Firewall rule weakening) unchanged: deleting WAF logging is not rule weakening.

### D-093 Pentest checklist coverage
- **Mapping:** `data/checklists/aws_pentest_checklist.yaml` maps every row of the consultant's internal AWS pentest checklist (source file `AWS_pentesting_checklist.xlsx`, sheet "AWS"; 51 rows, numbers 1 to 53 with 15 and 23 absent) to `status` (covered | partial | gap_rule | gap_data | pending_tracker | out_of_scope), `refs` (check IDs, `iam:`, `ap:`, `sig:`), `catalog_ids` and a one-sentence `note`. Only row number, service, test-case title and MITRE technique are kept; steps, commands, tools and IoCs are intentionally not copied. The `no` key is quoted in YAML (a bare `no` is a boolean). `scripts/checklist_coverage.py` renders `docs/CHECKLIST_COVERAGE.md` (`--check` fails when stale); `tests/test_checklist_map.py` checks unique rows, valid statuses, refs on covered rows, that every ref and catalog ID exists, and that the report is current.
- **Covered** means both the enabling configuration and who can perform the attack are detected. Rows 9 (user-data injection) and 25 (private zone DNS poisoning) are covered on the who-can analysis alone because the attack has no configuration precondition beyond the permission. Rows 13 and 33 are covered with notes: layer contents and which workloads pull a mutable ECR tag are not inspected.
- **IAM rules added by the lead (commit 8e48498, `shared/iam_analysis.py`):** `ec2_user_data_modify` (row 9), `lambda_config_injection` and `lambda_layer_publish` (row 13), `apigateway_policy_change` (row 18), `route53_record_change` (rows 25 and 3), `ecr_image_push` (row 33), `update_access_key` (row 44), `s3_acl_change` (row 2).
- **Attack signals (D-090 step, cached data only, not_collected and errors recorded):**
  - `inactive_access_key` (row 44): from the IAM credential report (`IamCollector.credential_report`, source `iam_credential_report`); a key exists when `access_key_N_last_rotated` is set and is inactive when `access_key_N_active` is false. Medium when the user is an administrator or can escalate (IAM analysis), else Low. Related IAM-13.
  - `two_active_access_keys` (row 49): both keys active, Medium. Related IAM-08, IAM-13.
  - `permissive_old_policy_version` (rows 41 and 51): `AuthorizationDetails.from_pages` now also keeps the non-default versions of customer-managed policies in a new field `policy_versions` (arn -> list of version_id, is_default, create_date, document); existing fields are unchanged and AWS-managed versions are not kept. A non-default version is broader than the default when it grants full admin, an IAM write action (fixed list of 19 escalation actions), an Allow action pattern the default does not cover, or a NotAction statement the default lacks. High for admin or IAM write, else Medium. Action level only: resources and conditions are ignored. Evidence lists version IDs and what is broader, never documents. No related catalog check.
  - `s3_acl_public_write` (row 2): from the bucket ACLs S3 checks cache (`("get_bucket_acl", bucket)`, source `s3_bucket_acl`); WRITE, WRITE_ACP or FULL_CONTROL to AllUsers or AuthenticatedUsers, High; Low when the cached ownership controls show BucketOwnerEnforced (grant ignored today). Block Public Access is not considered (flag more). Related S3-02, S3-05.
  - `ecr_mutable_tags` (row 33): from cached ECR repositories (source `ecr_repositories`); anything other than `IMMUTABLE` (including the `*_WITH_EXCLUSION` modes and a missing value) is mutable. Low; Medium when the repository is a vulnerable resource of ECR-01 in the same run. Related ECR-01.
  - Choices to review: root is skipped by both key signals (IAM-03 covers root keys); `inactive_access_key` is related to IAM-13 although that check is about unused active keys (closest access-key hygiene row). The credential report is only cached when IAM-01, IAM-03, IAM-04 or IAM-09 ran; a run with only IAM-08/IAM-13 lists it as not collected.
- **Catalog:** sig refs added to ATK-PS-001, ATK-IA-001 (key signals), ATK-PE-002, ATK-PE-003 (old versions), ATK-PS-012 (ACL), ATK-LM-004 (mutable tags, note updated; stays partial). No state changes.
- **Out of scope (documented per row, with related precondition checks as refs):** application bugs (rows 19 to 21 behind API Gateway; row 12 is partial because its blast radius is covered), contents of repositories, images and objects (rows 34, 37, 38), analyst tooling (row 39, CloudTrail CSV injection), host-level attacks (row 40, WorkSpaces) and runtime artefacts (row 5, leaked presigned URLs).
- **Result:** covered 37, partial 3 (12, 17, 32), gap_data 1 (31), pending_tracker 1 (16), out_of_scope 9, gap_rule 0. Rows 2, 9, 13, 18, 25, 33, 44, 49 and 51 moved to covered.
- **Open:** rows 31 and 32 (Cognito user pool sign-up and identity pool unauthenticated-role settings) need the optional read-only attack pass; row 16 (secrets in Lambda environment variables) waits on the user's tracker rows for the secret-scanning checks; row 17 authorizer cache settings need new data.

### D-094 Download everything zip, readable run labels, faster masking check
- **Bundle (user request, plan approved 2026-11-03):** Downloads has a "Download everything" button (`POST /e/{slug}/bundle`, `reporting/bundle.py`) that zips the latest raw run into `exports/` and downloads it straight away. Layout under one top folder named like the zip: `logs/` (scan.log, api_calls.json, api_calls_summary.csv, command_log.jsonl from `runs/` and `work/` when present), `reports/` (executive HTML, Excel tracker, AI `findings_*` exports), `lists/` (inventory.csv, summary.csv/json, `internet_exposed_resources.csv` = exposure.csv, new `attack_chain_resources.csv`, attack_paths.csv, attack_signals.csv), `scan/` (raw per-check output) and `README.txt` (scan time, accounts, regions, tool version, what is included and what is not). A missing executive report or Excel tracker is generated first; if that fails, or an older scan lacks exposure or attack data, the zip is still written and README.txt says what is missing (never silently left out). The old "Export zip" stays.
- **Choose the scan (user, 2026-11-04):** the Download everything card has a scan picker (latest selected); `POST /e/{slug}/bundle` takes `run` (folder name; unknown -> 404, empty -> latest). Each scan's zip has its own name (the stamp is that scan's time). AI final report exports are engagement-wide and built from the latest scan, so they are only included for the latest scan; for an older one README.txt says they were left out. The command log spans all scans and is always included.
- **Attack chain resources:** one row per step of every attack path (`attack_paths.json` resources[].steps[]): path_id, path_severity, path_title, step_no, stage, resource_type, resource_name, resource_id, resource_arn, account_id, region, check_id, evidence.
- **Name:** `<client>_<account ID>_<YYYY-MM-DD_HHMM><zone>_deliverables.zip`, e.g. `Acme-Corp_123456789012_2026-11-03_1625IST_deliverables.zip`; several accounts give `org-<N>accts`. The client part uses `reporting.output.slug`. The zip holds real identifiers (stated on the page and in README.txt).
- **Run labels:** the UI shows `Scan N · Tue 3 Nov 2026, 16:25 IST` in run pickers, compare, page ledes and Downloads (`reporting/runlabel.py`, Jinja filter `run_label`), with the folder name as a tooltip. Times use the server's local zone (user: IST); the zone abbreviation is used when it is 2 to 5 capital letters, else the offset (`+0530`). Run folders stay UTC `YYYYMMDDTHHMMSSZ` on disk (sorting, URLs, older engagements unchanged); `<option value>` keeps the folder name.
- **Masking check speed:** `privacy.mask.verify` matched the token map with one regex per real value per file (thousands of recompiles, re cache 512), which made the AI review page hang for minutes on large engagements. It now uses one prefix-trie pattern compiled once; the boundary rules and results are unchanged (checked against the old per-value search on random cases). trial-preview (789 tokens) 69 s -> 0.6 s; a client engagement (2,960 tokens) 60 s+ -> 1 s.

### D-095 Per-request API call log with exact parameters (purple team)
- **User request (2026-11-03):** the call log is used to train firewall and detection teams in purple-team assessments, so it must show every request with its real resource names and full detail. **User decision: nothing truncated or masked.** This supersedes the D-084 rule "request parameters are never recorded".
- **One entry per HTTP request:** every page of a paginated call and every retry attempt is its own entry (`call_id` groups one logical call, `page`, `attempt`; earlier attempts have outcome `retried`). Captured with botocore events registered once per client in the call wrappers (`before-parameter-build` exact params per page, `request-created` method / host / path+query / User-Agent, `response-received` status / request ID / S3 `x-amz-id-2` / error code) into a per-thread buffer drained after each page. A call answered without a request (stubs) or refused before sending gets one entry with the wrapper's params and no wire fields. Requests seen outside the wrappers are still logged.
- **Fields added:** `seq, call_id, page, attempt, principal_arn` (from the session's caller identity), `event_source` (`<signing name>.amazonaws.com`, CloudTrail eventSource), `params` (exact, including continuation tokens), `http_method, host, path, user_agent, http_status, error_code, request_id, extended_request_id`; at write time `ts_local` (system zone, IST), `resource` (Bucket or first `*Name/*Id/*Arn/*Identifier` param) and `cli` (equivalent AWS CLI command with exact values; continuation pages add `--starting-token <raw token>`, paginator limit keys become `--page-size`). Old keys stay; `pages` is 1 on the final attempt of a page that succeeded. Summary error counts exclude `retried`; `summary.json["api_calls"]` adds `retried`.
- **New file:** `api_calls.csv`, one row per request, columns in `reporting/calllog.py` `CSV_COLUMNS` (params as compact JSON). Spreadsheet formula neutralising (D-020) still applies to CSV cells; the JSON is byte-exact.
- **Never recorded (hard rule, not masking):** the Authorization header, signature and X-Amz-Security-Token (the user's live credentials), request and response bodies. No read-only operation the tool calls takes a secret as a parameter.
- **Where it goes:** the log holds real identifiers. It stays with the raw run: `api_calls.json`, `api_calls.csv` and `api_calls_summary.csv` are in `privacy.mask.UNMASKED_FILES`, so they are never copied to `masked/` and never reach AI agents. They are in the Download everything zip under `logs/`. The API calls tab adds a Resource column and a Find requests table (service and free-text filter over resource, host, path, request ID, CLI and params; first 500 shown, the CSV has all).
- **Cap:** `MAX_CALLS` raised from 200,000 to 500,000 entries (pages and retries now count); beyond it entries are counted as `not_logged`.
- **Shared naming:** `CLI_SERVICE` / `GLOBAL_CLI` moved to `core/cli_names.py` (used by `agents/repro.py` and the call log).

### D-096 AI review runs end to end from the GUI
- **User request (2026-11-05):** operate AI review purely through the web UI, including Claude Code on the Pro login.
- **Part A, structured-mode gaps:**
  - **Per-check redo.** Re-triage, Redraft and Re-run QA buttons, and an include-accepted-risks option on triage. Named checks are always redone.
  - **Stale outputs.** `run_stage` now moves a replaced triage or finding to `work/history/` (nothing is deleted), and clears what it justified: a new triage clears its approval, a new finding clears its QA verdict. A failed redo changes nothing. This also applies to `awsccr ai run`.
  - **Finding editor.** `/e/{slug}/ai/finding/{id}/edit`, masked text only. Save applies the `Finding` schema, `validate_finding` and `command_problem`, and refuses real values and identifier patterns (`privacy.mask.text_problems`, split out of `verify` with the same rules). The text stays in the form when refused. **Remove finding** moves the file to history. Each finding lists its own validation problems, so a blocked export has a fix on the page.
  - **`backends.yaml` editor.** `parse_backends` refuses invalid YAML, wrong shapes and unknown keys such as `api_key` before anything is saved. The editor also refuses `data_location: local` with a public `base_url`, since that would skip client consent. Files edited by hand are not URL-checked. `claude_code` must be `cloud`, enforced when loading. API keys stay in environment variables.
  - **Re-run from the page** (`rerun.py`), run by the server with no model, using the session's confirmed access. Organization connections are refused.
- **Bug fixed: re-runs broke the working set.** `./ccr rerun` wrote a run holding only the chosen checks, and that became the latest masked run, so every other triage and finding then failed validation. Re-runs now write a new full run: a copy of the latest run with those checks replaced. The earlier run is untouched and `summary.run.rerun` records what changed. The call log and operations keep both runs' requests (D-095). Run-level artifacts (exposure, attack paths, IAM analysis) stay as the full scan wrote them, because they need every check's data, so they can lag a re-run until the next full scan.
- Affects: `agents/{workfiles,runner}.py`, `agents/backends/`, `privacy/mask.py`, `rerun.py`, `agentcli.py`, `web/{ai,app,state}.py`, `templates/{ai,finding_edit}.html`, `static/style.css`.
- **Part B, Claude Code from the page** (`agents/claude_session.py`, **Agent team** card). Runs `claude -p` in the engagement folder on the user's login. The terminal command stays as a fallback.
  - **Limits on top of the rendered settings and hook:** `--setting-sources project`, no MCP servers, `--permission-mode dontAsk` with nobody to answer prompts, a fixed tool list, and `./ccr rerun` disallowed (the server re-runs instead, so the user still approves every re-run). The environment is an allowlist, so `ANTHROPIC_*` (which would bill an API key instead of the plan), `AWS_*` and other keys never reach it. Auto-memory is off.
  - **Fail closed:** `-p` skips the trust dialog and handles invalid settings silently, so nothing is assumed loaded. The run is stopped if its init report shows unexpected tools, MCP servers, another permission mode or another folder, if no init report arrives, or if a tool runs without a guard hook event. Agent files are re-rendered before every run.
  - **Gates are server-side:** one `claude -p` per phase. **Draft** is refused while any triage item is undecided. Replies to the agent are refused if they hold what looks like a real identifier.
  - **`claude-code` now needs Allow per client,** like other cloud backends. Before, the page offered no consent step for it. The terminal flow cannot enforce this.
- **Plan change: where the session ID and transcript live.** The plan put the session ID in `work/`. The leak check scans `work/` and treats UUIDs as leaks, so export would be blocked. The session ID is in `runs/agent_session.json` (0600, agents cannot read it), and the transcript in `work/transcripts/agent-*.jsonl` leaves out Claude's session and tool IDs and cost figures (12-digit decimals also match the account ID pattern) and replaces local paths with `<engagement>` and `<home>`. Everything else stays scanned.
- **For review, open issue: the folder path is not masked.** Claude Code sends its working folder path to Anthropic, in either mode. Engagement folders are named by the user, often after the client (for example `acme-2026-11`), so this breaks the D-055 aim that client identifiers stay on the laptop. This predates D-096. For now the card warns and asks for confirmation when the folder name contains the client's name. **Proposal:** use neutral folder names for new engagements, or run agents from a neutral path. Not changed, because the user decides how engagement folders are named.
- **Live guardrail probe (2026-11-06, Claude Code 2.1.318, a copy of `trial-preview`, decoy files).**
  - **Denied:** reads of `vault/`, `runs/` and `~/.aws`, Grep in `vault/`, `curl`, `aws --version`, `./ccr rerun --help`, `./ccr status; id`, writes to the folder root and `masked/`. WebFetch is not offered. The decoy text never appeared.
  - **Allowed:** `./ccr status`, `./ccr checks`, reads of `masked/`, writes under `work/`.
  - **Environment:** no MCP servers, `apiKeySource: none`, only built-in plugins, and no Skill tool. The model reported no user-level CLAUDE.md or memories.
  - **Subagents:** the stream shows the guard hook firing for their Bash and Write calls. A subagent's allowed calls ran; it declined to attempt the denied ones, so denial inside a subagent was not observed directly.
  - **Real-CLI differences it found, all fixed:** init reports `Agent` as `Task`; an untrusted folder's allow rules are ignored under `-p`, so nothing could run (the rendered allow and deny lists now go on the command line too); `message` can be a plain string on system events.
- **Not done: the full agentic trial.** It would not pass validation on this data, as below.
- **For review, proposal: masking turns common words into real values.** `privacy/mask.py:128` also tokenises each path part of a resource name, so a log group `/aws/...` makes `aws` a "real value". Every `aws ...` command then fails the leak check. `trial-preview` has 34 such problems today (76 hits on that one token), which blocks its export and would keep agents retrying `validate-work`. It predates D-096. The D-096 editor and agent replies inherit it: a command starting `aws` is refused on such an engagement. **Proposal:** stop collecting generic words as path parts, and ignore them in `verify`. Not changed, because it loosens a leak rule (D-055 prefers over-masking).

### D-097 Download everything zip extracts on Windows
- **User report (2026-11-06):** Windows refused many files in the zip, path too long. On a real client zip the longest full path was 285 characters after Extract All from a typical Downloads folder (limit 260): Extract All makes a folder named after the zip, the zip's top folder repeated that name, and some check folders are 102 characters.
- **Fix, inside the zip only:** the top folder is now `<account|org-Naccts>_<stamp>` (unique per account and scan, so extracting several zips together cannot overwrite one with another). Check folders become `<check ID>_<start of name>`, at most 36 characters, for example `scan/ecs/ECS-09_ecs_task_definitions_should_c/`. The client part of the zip name and of the Excel name in the zip is capped at 20 characters.
- **Target:** at most 218 characters from `C:\Users\firstname.lastname\Downloads\`, because Excel will not open a file with a longer path. The same real scan now has a longest path of 205, with file contents unchanged. A much longer base folder, or scans named with an unusually long stamp, can still go over 218 but has room before 260.
- **New file:** `lists/scan_index.csv` maps each short folder to its check and to `output_path`. `summary.csv` and `summary.json` stay byte-exact, so their `output_path` still gives the on-disk folder; README.txt says so.
- **Unchanged:** the run folders on disk (the CLAUDE.md output layout). The zip name format is the same unless the client name is over 20 characters. The older **Export zip** uses the same short check folders. Zips already downloaded are not changed; download again.
- Affects: `reporting/bundle.py`, `web/app.py`, `tests/web/test_bundle.py`.


### D-098 UI redesign for the team presentation ("cold room", refines D-069)
- **User request (2026-11-06):** make the frontend look polished and industry grade for a team presentation tomorrow, without affecting functionality.
- **Direction:** the chrome is cold and quiet so severity is the only warmth on screen. Dark stays the default, light stays available, the banditAyush branding stays in the sidebar and footer.
- **Shell:** the six engagement steps moved from a crowded header to a vertical rail in a sticky sidebar, with client, Compare, connected account and theme. Result views are underlined tabs. Below 900px the sidebar becomes a top block.
- **Control map (new, replaces the per-service stacked bars):** on Results, every check is one square grouped by service, worst first. A square opens the check, a service name filters. Hollow squares are not applicable, so status is not told by colour alone. Built from data already in `summary.json`; no Python changed. With a service filter on, other services' squares dim and carry no check IDs or links, so a filtered page names only that service's checks (`test_dashboard_and_service_filter` holds this). The donut, legend, service filter pills and table all stay.
- **Fonts, replacing D-069's Atkinson:** Schibsted Grotesk for the interface, JetBrains Mono only for literal identifiers. Both OFL and bundled, so the UI still works with no network. The Atkinson files were removed. Schibsted's tabular figures also widen commas and periods, so `tnum` is applied only to number-only elements, not the body.
- **Status colours changed:** critical `#e5484d` and good `#2aa866`, softer than D-069's. The dataviz validator passes CVD separation (worst adjacent delta E 11.2) and contrast >= 3:1 in dark. It flags the amber's lightness and the neutral's chroma; those two rules are for categorical palettes and do not apply to a status scale.
- **Behaviour changes, all presentation:** `window.confirm` became a styled dialog with the same contract (Cancel or Escape sends nothing; Continue submits with the button's name and value). "Check configuration" on Scope is folded unless it was just saved or rejected. Scope shows a live count beside Start scan. The AI review index is sticky and shows the current section. The Run page shows a percentage.
- **Copy fixes:** "Scan Scan 2" in the result pages, a doubled tick on "Confirmed", and orchid (which means error) on Inventory's finding counts. Added a favicon (the missing one was a 404 on every page) and defined `--panel-2`, which the donut track used but nothing set.
- **Verification:** before and after, a headless browser recorded every form, field, default value, button value, confirm text, link, JS hook and ID on 20 pages. Result: 0 lost or changed. Real flows were driven in the browser against moto, including a full scan. QA data was a throwaway engagement built from masked runs only.
- **Not changed:** the executive HTML report keeps its own styling. Timestamps in Run details and on the engagement list are still UTC as before (see the local-time preference); changing them needs Python and is out of scope for this visual pass.
- Affects: `web/static/style.css`, `web/static/app.js`, `web/static/fonts/`, `web/templates/*`.

### D-099 AI review page was stale after a job finished
- **User report (2026-11-06):** the triage phase asked for approvals, but the place to approve showed no decisions waiting.
- **Cause:** a bug in the page, not the data. The page is rendered when the job starts and only the log updates after that. The agent's reply arrives in the log and says it stopped for approvals, while the Triage section below still shows the empty state from before the run. On `eng-gui-probe` a fresh request returned all 36 decisions with their forms. The only hint was a small "Refresh to see the results" link. It predates D-098.
- **Fix:** a page that watched a job run reloads itself when the job ends. A page opened after the job ended does not, so there is no loop. If anything in a form was edited the page does not reload, so typing is never lost, and the refresh link shows as a button. A "N triage decision(s) are waiting for you" prompt links to the Triage section, and the job card moved to the top of the page. While a job runs with no decisions yet, Triage says so instead of "No triage yet".
- **Scan page unchanged:** it shows only the job, so nothing on it goes stale.
- Affects: `web/templates/ai.html`, `web/static/app.js`, `web/static/style.css`, `tests/web/test_ai.py`.

### D-100 One AI review per scan, and a rebuilt AI review page
- **User report (2026-11-06):** the page was confusing, showed data from earlier scans, showed "done" at 13/33 items, and its findings came from the previous run.
- **Cause:** triage files, approvals, findings, QA, the agent session and its reply were not tied to a scan, so they piled up across scans. On `eng-gui-probe` the 33 was every approval from all scans, while that scan owed 13 findings.
- **Bug found, more serious than the display:** agents write triage files directly, so a new triage kept the approval given to the old one. The draft gate then saw nothing pending, and findings were drafted on approvals nobody gave for that scan. Evidence and exports from earlier scans could also reach the new report.
- **Fix: a review belongs to one scan** (`workfiles.sync_review`, recorded in `runs/review.json`).
  - A new full scan moves the whole working set to `runs/reviews/<scan>/`. Nothing is deleted. Agents cannot read `runs/` and validation does not scan it, so a new review is not influenced by the old one. The agent session is dropped too.
  - A re-run keeps the review (D-096) but sets aside the triage, decision, finding and QA of the re-run checks, because their result may have changed. This is new behaviour, chosen conservatively.
  - An approval stores a fingerprint of the triage it approved (`triage_sha`). If the triage changes, the decision no longer counts and the page says so. Approvals without a fingerprint stay valid, so a hand-written `approvals.json` keeps working.
  - Evidence and exports older than the review are not used or listed in it. Old exports stay on Downloads.
  - **Existing engagements** are sorted the first time they are opened: only work written after the latest scan, for checks in it, stays. An approval stays only if given after its triage. The rest moves to `runs/reviews/before-<scan>/`.
  - **Effect on real folders:** `eng-gui-probe` keeps its 14 triage files and 13 findings, but its old approvals no longer count, so 14 decisions are pending. `trial-preview` starts clean, because its work predates its latest scan.
- **Progress counts:** drafting now expects a finding only for an approved `confirm`. The count is the owed files that exist, not raw writes. A job lists what it expected and did not write, and a model job with failed items ends as `failed` rather than a green done.
- **Page rebuilt:** which scan is under review, four steps with their state, one "next" line, then Triage, Your decisions, Draft and QA, Evidence and export, with tools and settings last. One **Run with** list covers Claude Code and models (`POST /ai/step`). Decision buttons state the consequence ("Approve: write a finding"). Validation problems are grouped by cause. A finished job can be dismissed, and one from an earlier scan is not shown.
- **New guard:** an AI job cannot start during a scan, or a scan during an AI job, because a scan changes which review the files belong to.
- **D-096 masking proposal:** decided by the user, see D-101.
- Affects: `agents/{workfiles,schemas,validate,runner,claude_session}.py`, `evidence.py`, `rerun.py`, `cli.py`, `agentcli.py`, `web/{ai,app,state}.py`, `templates/ai.html`, `static/{app.js,style.css}`, `tests/web/test_ai.py`, `docs/ENGAGEMENT_GUIDE.md`.

### D-101 AWS's own path words are not client values (user decision on the D-096 proposal)
- **User decision (2026-11-06):** fix it, knowing it narrows a leak rule.
- **Problem:** each path part of a resource name was collected as a client value, so `/aws/lambda/x` made `aws` and `lambda` "real values". `arn:aws:` became `arn:LOGS-LOG-GROUP-2:`, and every `aws ...` command failed the leak check.
- **Fix (`privacy/mask.py`):** a fixed list of AWS path and service words (`AWS_WORDS`) and service principals (`lambda.amazonaws.com`) are not collected, not masked and not flagged by `verify` or `text_problems`. The match is on the exact word, case-insensitive: `aws-prod-logs` and `/aws/lambda/acme-payments` still have their client parts masked.
- **Trade-off:** a client resource named exactly one of these words stays unmasked. These words do not identify a client.
- **Existing engagements:** old token maps keep their entries, so old tokens still unmask, but the words are no longer masked or flagged. Masked copies made before this keep tokens such as `arn:LOGS-LOG-GROUP-2:` until the next scan or `awsccr mask`.
- Affects: `privacy/mask.py`, `tests/privacy/test_mask.py`.

### D-102 Agent logs warn instead of blocking, with common words and Export anyway (user decision)
- **User report and decision (2026-11-06):** a real-identifier flag on two large agent logs blocked export with no way to see what matched or move on. The user chose both options offered.
- **Logs no longer block.** `validate_work` leaves out `work/transcripts/`, because no export contains them. This narrows a leak rule. Everything else in `work/` and `report/` still blocks. `ccr validate-work` follows the same rule.
- **Warnings.** The page lists each match by token, file and line. The real word and its context appear only in the "Show real identifiers" view, and the warning says that removing a log does not undo a value being sent.
- **Mark as common word.** Offered only in the real-identifier view, so nobody decides without seeing the word. The token goes in `common` in the vault's token map, where agents cannot reach it. The value stays masked and is no longer flagged by any check in this engagement, including in findings. Can be undone. Anything that looks like an identifier (account ID, ARN, IP, email and similar) is refused. Each change is in the command log, by token only.
- **Export anyway.** Needs a reason, is refused by the server without one, and overrides every validation problem. The reason, export name and problems are in the command log. Export is the only thing it skips: the masked working copy and the agents' rules are unchanged.
- Affects: `privacy/{mask,tokens}.py`, `agents/validate.py`, `web/{ai,app}.py`, `templates/ai.html`, `static/style.css`, `tests/web/test_ai.py`, `docs/ENGAGEMENT_GUIDE.md`.

### D-103 boto3 is installed with the CRT extra, for `aws login` profiles
- **User report (2026-11-06):** connecting with a profile created by `aws login` failed with `Missing Dependency: Using the login credential provider requires an additional dependency`.
- **Fix:** `pyproject.toml` now requires `boto3[crt]`, so `awscrt` comes with every install. botocore needs it for any profile with a `login_session` entry.
- **Restart needed after installing:** botocore checks for `awscrt` once, at import, so a running `awsccr serve` must be restarted to see it.
- Affects: `pyproject.toml`.

### D-104 Check folders in zips are the check ID only (refines D-097)
- **User report (2026-11-17):** "file path too long" errors still happen when extracting the deliverables zip. The user asked for check folders named by number, such as `EC2-01`.
- **Change:** inside the zip, a check folder is now only its check ID: `scan/ec2/EC2-01/`, which was `scan/ec2/EC2-01_ebs_snapshot_publicly_accessib/`. IDs are unique and never reused (catalog rule), so they cannot collide. A folder with no known check ID becomes `x-<8 hex hash>`. `MAX_CHECK_FOLDER` is removed. The `scan/<service>/` level stays so the zip can still be browsed by service.
- **Effect:** on the real finnable scan, the longest scan path from `C:\Users\firstname.lastname\Downloads\` drops from 199 to 172. The longest entry overall is now the Excel tracker at 180 (204 with a 20-character client name, still under 218).
- **Unchanged:** run folders on disk, `summary.csv`/`summary.json`, and file names inside each check folder. `lists/scan_index.csv` maps each ID folder to its title and on-disk `output_path`. The README.txt in the zip says so. The older Export zip uses the same folders. Zips already downloaded are not changed; download again.
- Affects: `reporting/bundle.py`, `tests/web/test_bundle.py`.

### D-105 Manual secrets sweep writes raw values to a quarantined folder (user decision; exception to a hard rule)
- **User request (2026-11-17):** for engagements that ask for it, extract every likely hardcoded-secret location into files so the user can run their own regex over them. Start with Lambda environment variables and CloudFormation parameters, then add more services.
- **User decision:** raw values, quarantined. This is a scoped exception to the hard rule "Never write secret values into any output file". CLAUDE.md now names the exception.
- **Where:** `<engagement>/secrets/<UTC stamp>/` holds `extract.tsv` (one value per line: service, region, ARN, location, value; tab, CR, LF and backslash escaped), `extract.jsonl` (full records), `templates/<account>/<region>/<stack>.<json|yaml>`, `manifest.json` (counts and errors only, no values), `api_calls.json` (request parameters only, as D-095) and `sweep.log`. Folders are 0700 and files are 0600 whatever the umask. `secrets/` is created on first use, so older engagements still load.
- **Quarantine:** the folder is not in the download allowlist (`/file` returns 404), the bundle and export zips never read it, masking never reads it, and the agent settings and guard hook deny `secrets/` explicitly (the guard already allowed reads only in masked/work/report). The UI and the job log show counts and errors only.
- **Sources (registry in `secrets_sweep.SOURCES`):** `lambda_env` (ListFunctions `Environment.Variables`, $LATEST only; an `Environment.Error` makes the source PARTIAL), `cfn_stack_params` (DescribeStacks `Parameters` and `Outputs`; AWS returns NoEcho values masked with asterisks, and they are kept as returned), `cfn_template` (GetTemplate, original stage, written raw, plus each template parameter `Default`). GetTemplate is new in the CFN collector and in the read-only policy. <!-- pragma: allowlist secret -->
- **Errors never read as clean:** a source that fails in a region is ERROR in the manifest, and one stack failing makes the source PARTIAL. The sweep status is OK, PARTIAL or ERROR. An unexpected failure still writes a manifest with status FAILED, so no raw folder is left undescribed. The CLI exits 2 unless the status is OK.
- **Not a check:** no catalog ID, no severity, never part of a scan.
- Affects: `secrets_sweep.py` (new), `services/cfn/collector.py`, `engagement.py` (docs), `agents/render.py`, `cli.py`, `web/{app,state}.py`, `templates/secrets_sweep.html`, Results sub-nav templates, `iam-policy/readonly-audit-policy.json`, `CLAUDE.md`, tests.

### D-106 The secrets sweep is a manual Results sub-page, single account (user decision on placement)
- **User decision (2026-11-17):** a manual trigger, because most engagements do not need it. It is a "Secrets sweep" sub-page under Results, next to Exposure, Inventory and Attack paths, and the 6-step rail is unchanged. The Results empty state links to it, so it works before any scan. CLI: `awsccr secrets-sweep`.
- **Regions:** pre-selected from the last scan's scope. With none ticked, the home region is used (same as Scope).
- **One account only (conservative):** with organization access the page and POST refuse, because the connected session is the org reader, not the member account. Connect with the member account's profile or role to sweep it.
- **No overlap with scans:** a sweep and a scan share the process-wide API call log, so each refuses to start while the other runs.

