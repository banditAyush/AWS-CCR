# RUNBOOK: autonomous build of aws-ccr

This is the single master task file. It supersedes `docs/PHASE_1.md` (delete that file if present) and every "stop at review gate" rule found anywhere else. `docs/PLAN.md` remains the design reference; this runbook says how to execute it.

## 0. Operating mode

- **Work autonomously through the phases in order.** Do not wait for approval between phases.
- **Resumable state lives in `docs/PROGRESS.md`.** Create it at the start. At the start of every session: if it exists, read it and continue from its "Next action". Update it after every completed task (see section 1).
- **Decide, log, continue.** When something is ambiguous or underspecified, do not stop to ask. Choose the most conservative interpretation (flag more, never less), implement it, and log it in `docs/DECISIONS.md`. The user reviews decisions in one batch at the end.
- **The only times you stop and ask the user** are in section 2.
- If the user sends "continue", resume from `docs/PROGRESS.md`.

## 1. State files (create and maintain)

### `docs/PROGRESS.md`
- Phase checklist (1 to 7) with status: `todo | in_progress | done | blocked`.
- Per-check table (added in Phase 3 onwards): `check_id | module | status (todo/done/deferred/blocked) | tests | notes`.
- `Last session summary` (3 to 6 lines) and `Next action` (one specific line).

### `docs/DECISIONS.md`
One entry per judgment call. Format:
```
### D-<nnn> <short title>
- Context: what was ambiguous
- Options considered:
- Chosen: and why
- How to change it: file/setting
- Affects: check IDs or components
```
Log anything the docs did not explicitly specify: detection definitions, thresholds, field names, deviations, workarounds. If you are unsure whether something needs a log entry, add one.

### `docs/DEFERRED.md`
Any catalog check not implemented, with the reason (for example, needs an API with no read access, needs client input). Deferral is allowed only with a reason, and never for convenience.

## 2. Hard stops (the only reasons to stop and ask)

1. **Before the first real AWS call (Phase 5).** See Phase 5. Never call AWS before that.
2. A required input is missing and cannot be derived (for example no `.xlsx` in the repo, Python 3.12 unavailable).
3. An action would be destructive or outside the repo folder (deleting user files, installing system packages, pushing to a remote).
4. A previous decision in `docs/PLAN.md` would need to change. Propose the change in `docs/DECISIONS.md`, and stop only if you cannot proceed without it.

Everything else: decide, log, continue.

## 3. Quality gates (apply to every task, no exceptions)

- `ruff check`, `ruff format --check`, `mypy`, and `pytest` must pass before a task is marked done. Run them. Do not claim success without running them.
- Every check has tests covering: vulnerable, not vulnerable, no resources, and error (AccessDenied) cases. Prefer moto. Where moto does not implement the API, use botocore `Stubber` or fixture responses.
- Verify every boto3 operation name and response field against the installed botocore service model (for example `client.meta.service_model.operation_names`) rather than memory.
- **Commit locally** at the end of each completed phase, and for Phase 7 after each service. Clear message, never push.
- Never write secrets into any output file (see redaction rule in Phase 2).
- Update `docs/PROGRESS.md` after each task.

---

## Phase 1: Scaffold and catalog (offline, no AWS)

### Inputs
- The tracker Excel is somewhere in the repo (an `.xlsx`). Move it to `data/source/AWS_Config_Review_Tracker_Master.xlsx` (rename if needed). Never modify it.
- Use only the **Test Cases** sheet. Ignore `Sheet1` (incomplete earlier ID attempt) and `Overview` (except as reference for the status vocabulary).

### Tracker layout (verify against the file, report any difference)
- Test Cases sheet: headers on row 2, data from row 3. Columns: S. No., Service, Test Case, Condition, Impact, Likelihood, Severity, Remarks.
- Service is filled only on the first row of each service: forward-fill it.
- A new test case starts on any row where the Test Case cell is non-empty. S. No. may be blank for some test cases and some numbers are skipped, so do not rely on it.
- Condition rows follow with Test Case blank. A test case without Condition rows carries its ratings on its own row.
- Expected from a prior reading: 174 test cases, 43 services. Report any difference.

### 1.1 Repo skeleton
- Create the structure in `docs/PLAN.md` section 6, with `__init__.py` files where needed.
- `pyproject.toml`: Python >=3.12; runtime deps `boto3`, `PyYAML`, `openpyxl`; dev deps `pytest`, `moto`, `ruff`, `mypy`, `pre-commit`, `detect-secrets`; console script `awsccr = awsccr.cli:main`. Configure ruff, mypy (strict where practical), and pytest.
- `README.md`: purpose, setup, pointer to `CLAUDE.md` and `docs/`.
- `config/settings.example.yaml` and `config/checks.yaml` as documented examples: targets via `profile` or `role_arn` + `external_id` + `mfa_serial`; `regions` list or `all`; `global_home_region`; `output_dir`; `concurrency`; `thresholds` (see Phase 4). Fake values only.
- Use a virtual environment: `python3.12 -m venv .venv`, then `pip install -e ".[dev]"`.

### 1.2 Repo hygiene
- `.gitignore`: `output/`, `config/settings.yaml`, `*.local.yaml`, `.env*`, `.venv/`, caches, `__pycache__/`, credentials files.
- `.pre-commit-config.yaml`: `detect-secrets`, `ruff`, plus a **local hook** blocking AWS access key patterns (`AKIA`/`ASIA` + 16 chars), 12-digit account IDs, and ARNs containing real account IDs. Allow the fake `123456789012` only under `tests/`. Install the hook. Prove it blocks a deliberately planted string, then remove the string.

### 1.3 `scripts/build_catalog.py`
Reads the tracker, writes `data/checks_catalog.csv`. Idempotent: re-running must not change existing IDs.

Columns: `check_id, service, service_prefix, scope, title, module_name, severity, rating_rows, automation, report, remarks, cis_reference, owner_check_id, source_row, retired`

Rules:
- **check_id**: `<PREFIX>-<NN>`, NN two digits, sheet order within each service. Prefixes (adjust only if a collision forces it, and log it): EC2, IAM, S3, RDS, LAMBDA, EKS, VPC, CFN, APIGW, CT, CW, ACM, EB, CF, CONFIG, R53, KMS, SNS, SQS, ELB, ELBV2, SES, SM, SECHUB, DDB, ECR, REDSHIFT, GLUE, SSM, EFS, INSPECTOR, GUARDDUTY, NFW, SAGEMAKER, EMR, ASG, WORKSPACES, KINESIS, WAF, APPFLOW, BACKUP, MQ, NEPTUNE.
- **Stability**: if the catalog exists, match rows by (service, title), keep IDs, give new rows the next free number, mark rows missing from the tracker `retired=true`. Never renumber or reuse.
- **module_name**: snake_case slug of the title, unique within the service (for example `imdsv2_not_enabled`). Log collisions.
- **rating_rows**: JSON list of `{condition, impact, likelihood, severity}` per row of the test case.
- **severity**: the single rating if there is one or all rows are identical, otherwise `TBD`.
- **automation**: `automated | partial | manual`, from reading **every** Remarks cell. Remarks about manual verification make it `partial` or `manual`. Expect at least: Sensitive Data in Instance User Data, RDS Transport Encryption Disabled, RDS Instance Encryption, Function with Admin privileges, Lambda function unrestricted access/exposed, Lambda cross account access. Log each flagged row and the remark that triggered it.
- **report**: `false` where Remarks say DO NOT REPORT (expected: CloudTrail "Trail not integrated with CloudWatch"). Log each.
- **scope**: per check, `global | regional`. Default from the service (IAM, CloudFront, Route 53 global; S3 global listing with regional buckets, treat as `global` with internal region resolution; WAF has both CloudFront-scope and regional ACLs, so treat as `regional` plus a global-scope pass for CloudFront ACLs, and log how you implemented it). A check may override its service default: for example IAM Access Analyzer is regional even though IAM is global. Mark each override and log it.
- **cis_reference**: empty. **owner_check_id**: fill using the overlap decisions below.
- Preserve tracker titles exactly. Do not fix typos; list them in the review file.

### 1.4 Overlap ownership (decide and log)
Identify checks that are the same logic under several services (WAF not in use under API Gateway, WAF and CloudFront; public cluster checks under Redshift and EMR; backup disabled under RDS, EFS and DynamoDB; CloudTrail logging under IAM and CloudTrail; security-group exposure checks under EC2, RDS, ELB, EKS, Redshift). For each group choose one owner, fill `owner_check_id` on the others, and log the grouping. The owner holds the logic in `src/awsccr/shared/` or its own module; the others call it and still produce their own output under their own service folder.

### 1.5 Tests and review file
- pytest tests for the script using a small synthetic workbook: forward-fill of Service, blank S. No., test cases with and without Condition rows, `TBD` logic, ID stability across two runs, retirement of a removed row.
- Generate `docs/CATALOG_REVIEW.md` from the catalog: totals (and any difference from 174 / 43), per-service counts, prefix and scope mapping, all non-automated rows with triggering remark, all `report = false` rows, `TBD` vs applied counts, overlap groups with owners, tracker anomalies (duplicate titles, missing S. No., typos, rows that did not parse cleanly).
- Do not stop here. The user reviews `docs/CATALOG_REVIEW.md` and `docs/DECISIONS.md` at the end.

Done when: tooling passes, catalog and review file exist, pre-commit blocks the planted key and account ID. Commit.

---

## Phase 2: Core framework (offline)

Build `src/awsccr/core/` and supporting packages. Design rules are in `CLAUDE.md`; specifics below.

- **models.py**: `Status` enum (`VULNERABLE, NOT_VULNERABLE, NOT_APPLICABLE, MANUAL_REVIEW, ERROR`); `Resource` (resource_type, name, id, arn, account_id, region, compliant, reason, details dict); `CheckResult` (check_id, status, resources, errors, evidence, notes); a `vulnerable_resources` property (non-compliant resources).
- **catalog.py**: loads `data/checks_catalog.csv` into typed entries (rating_rows parsed, retired rows excluded from runs).
- **base_check.py**: abstract `Check` with `id`, optional `scope` override, and `run(ctx) -> CheckResult`. Metadata comes from the catalog entry, never from the class.
- **registry.py**: auto-discovers modules under `awsccr.services.*.checks`. Errors on duplicate IDs, IDs not in the catalog, or a module name that does not match the catalog `module_name`.
- **session.py**: named profile; assume-role with `external_id` and optional `mfa_serial` (prompt for the token at runtime, never store it); regions from a list or `all` enabled regions (opt-in regions that are not enabled are excluded); account ID via STS; cached clients; botocore retries in adaptive mode with a sensible max attempts; `global_home_region` for global endpoints.
- **collector base and aws_helpers.py**: one place for API calls (call and paginate wrappers). They translate `ClientError` into typed errors (`AccessDenied`, `ServiceNotEnabled`/region not opted in, `Throttled` after retries, `NotFound`) and **record every operation name** (service plus operation) so the IAM policy can be generated from real usage in Phase 6. Collectors cache per (account, region).
- **runner.py**: builds a plan of (check, account, region-or-None). Global checks run once per account. Thread pool with configured concurrency. An exception inside a check becomes an `ERROR` result with a short non-secret message, never a crash and never a silent pass.
- **Status aggregation per check across accounts and regions**: any vulnerable resource gives `VULNERABLE` (errors are still listed); otherwise any error gives `ERROR`; otherwise if the catalog automation is not `automated` give `MANUAL_REVIEW`; otherwise no resources evaluated gives `NOT_APPLICABLE` with a reason; otherwise `NOT_VULNERABLE`.
- **rating/**: applies the catalog severity. `TBD` stays `TBD`, and `rating_options` (the catalog rating rows) are included in the JSON.
- **reporting/**: writes `output/<client>/<timestamp>/<service_slug>/<module_name>/` with the four files, plus `summary.json` and `summary.csv`. JSON includes check metadata (id, title, service, severity, rating_options, report, automation), run info (accounts, regions, start/end), status, errors, resources with full details. CSV uses exactly the columns in `CLAUDE.md`. Atomic writes, UTF-8, stable ordering. A check with `report = false` is flagged in JSON and summary.
- **Redaction**: `core/redact.py`, used wherever evidence could contain secrets (user data, environment variables, policy text with keys). Output stores only the finding type, location (line number or key name), and a masked preview. Never the secret value. Test it.
- **cli.py**: `awsccr run --client NAME [--config PATH] [--service S] [--check ID|module] [--profile P] [--regions a,b|all] [--output-dir D]`, `awsccr list [--service S]`, `awsccr validate` (catalog vs registry consistency), plus `report-excel` and `gen-policy` registered later. If the selection is only global checks, `--regions` is an error; with a mixed selection regions apply only to regional checks, and the CLI says so.
- **scripts/new_check.py**: scaffolds a check module, its test, and verifies the catalog row exists.
- **tests**: unit tests for every core component, an end-to-end test of a dummy check through the runner and writers, and a catalog-coverage test (`tests/test_catalog_coverage.py`): every non-retired catalog ID must have a registered check or an entry in `docs/DEFERRED.md`. Initially allow all IDs to be absent; tighten as services land.

Commit when done.

---

## Phase 3: EC2 (all 11 checks, offline)

Collector `services/ec2/collector.py`; one file per check. Use the catalog for IDs, titles, and flags. Detection starting points (verify operation names and fields against botocore):

| Check | Approach |
|---|---|
| EBS snapshot publicly accessible | `describe_snapshots(OwnerIds=['self'])`; `describe_snapshot_attribute(Attribute='createVolumePermission')`; public if group `all`. Record `Encrypted`. Include account-level `get_snapshot_block_public_access_state` as evidence. |
| EBS volume not encrypted / default encryption disabled | `describe_volumes` `Encrypted`; `get_ebs_encryption_by_default` per region. Either condition is reported, with its own reason. |
| AMI publicly accessible | `describe_images(Owners=['self'])` `Public`; record `Encrypted` via block device mappings; `get_image_block_public_access_state` as evidence. |
| IMDSv2 not enabled | `describe_instances` `MetadataOptions.HttpTokens != 'required'` for non-terminated instances. Record `HttpEndpoint`, public IP, and instance profile as evidence. Include `get_instance_metadata_defaults` as evidence. |
| Sensitive data in instance user data | `describe_instance_attribute(Attribute='userData')`, base64 decode, scan for secret patterns (keys, passwords, tokens). Partial check: result is vulnerable when patterns match, otherwise `MANUAL_REVIEW`. Redact all values. |
| Unused EC2 key pairs | `describe_key_pairs` vs key names referenced by instances. State the limitation (launch templates not inspected) in the notes. |
| Default SG unchanged and in use | `describe_security_groups` `GroupName == 'default'`; "in use" via network interfaces; "unchanged" means rules still the default. |
| SG unrestricted to common admin ports | Ingress from `0.0.0.0/0` or `::/0` covering configured admin ports (default 22, 3389), including ranges and protocol `-1`. Port list from `config/checks.yaml`. |
| SG unrestricted to service ports | Same logic with a configurable service-port list. Default: 21, 23, 25, 135, 139, 445, 1433, 1521, 2049, 3306, 5432, 6379, 9200, 27017. Log the default as a decision. |
| Instance termination protection disabled | `describe_instance_attribute(Attribute='disableApiTermination')` per instance, throttle-aware. |
| Unverified AMI in use | Instance `ImageId` to `describe_images`. Unverified if the owner is not self or an Amazon-verified alias (`amazon`, `aws-marketplace`), or the image is not found. Log the definition. |

Put the shared security-group exposure logic in `shared/security_groups.py` so later services reuse it. Each check records `reason` per resource. Add all 11 to `docs/PROGRESS.md`. Commit.

---

## Phase 4: IAM (all checks in the catalog, offline)

IAM is global (no region parameter), except where a check is regional by override (Access Analyzer). Use `global_home_region` for the endpoint. Generate and cache the credential report once per account (`generate_credential_report`, poll, `get_credential_report`). Thresholds come from `config/checks.yaml` `thresholds` (defaults below, logged as decisions): key and SSH key age 90 days, unused credentials 90 days. Where the tracker's Remarks or Conditions state a threshold or policy value, use that instead. Read the catalog remarks for each check, as they are the authority.

| Check | Approach |
|---|---|
| Root account usage within last 90 days | Credential report row `<root_account>`: `password_last_used`, `access_key_1_last_used_date`, `access_key_2_last_used_date`. |
| Root account hardware MFA absent | `get_account_summary` `AccountMFAEnabled`; `list_virtual_mfa_devices` to detect a virtual root device. Report as "No MFA for Root Account" per the tracker remark. Log how a virtual device is treated. |
| Root account access keys present | `get_account_summary` `AccountAccessKeysPresent`. |
| Console user MFA absent | Credential report `password_enabled` true and `mfa_active` false; cross-check with `list_mfa_devices`. |
| Overly permissive IAM policies for IAM user | Attached managed and inline policies (and group-inherited if the catalog wording implies it) with Allow, Action `*` or `service:*`, Resource `*`. Fetch documents with `get_policy_version` and `get_user_policy`. Log the definition. |
| Multiple IAM identities with admin privileges | Count users, groups, and roles with `AdministratorAccess` or an equivalent full-wildcard policy. Vulnerable above a configurable count (default more than 1). |
| Weak password policy | `get_account_password_policy` (no policy means vulnerable). Compare with the values in the tracker remark. |
| IAM access keys not rotated | `list_access_keys`, active keys older than the threshold. |
| Account with unused credentials enabled | Credential report: password or active key unused beyond the threshold, or never used. |
| Cross-account role without ExternalID or MFA | `list_roles`; trust policy principals from another account, with no `sts:ExternalId` and no `aws:MultiFactorAuthPresent` condition. Skip service-linked roles and service principals. Evidence note: `iam:UpdateAssumeRolePolicy` should be denied to non-admins (manual follow-up). |
| IAM Access Analyzer disabled | `accessanalyzer.list_analyzers` per region (regional check). Vulnerable per region with no active analyzer. |
| IAM SSH public keys not rotated | `list_ssh_public_keys` per user, `UploadDate` older than the threshold. |
| Unused access keys enabled | `get_access_key_last_used` for active keys, never used or unused beyond the threshold. |
| Unused IAM groups | `list_groups`/`get_group` with no members. |
| IAM identities with inline policies | Inline policies on users, groups, and roles (skip service-linked roles). |
| Permissions not assigned through groups | Users with directly attached managed or inline policies. |
| CloudTrail logging disabled (listed under IAM) | Owned by the CloudTrail check. Implement the shared logic in `shared/cloudtrail.py` (`describe_trails`, `get_trail_status`); this check calls it. The CloudTrail service reuses it in Phase 7. |

Also add any IAM catalog rows not listed above using the same approach. Commit.

---

## Phase 5: Real-account trial run (the one planned stop)

Offline work ends here. Before anything touches AWS:

1. Ask the user, in one message: which AWS profile to use (a test or own account, never a client account), which region(s), and whether to grant **standing authorization** for read-only runs against that profile for the rest of the work. Say that no mutating calls will be made.
2. Run `sts get-caller-identity` through the tool, show the result, and ask the user to confirm it is the intended account. Never write the account ID into any tracked file. Output goes only to `output/`.
3. Run `awsccr run` for EC2 and IAM. Inspect every output file. Fix bugs, wrong assumptions, throttling, pagination gaps, and unreadable output. Re-run until clean. Log each fix in `docs/DECISIONS.md`.
4. Confirm the status aggregation, the four output files, CSV columns, the `TBD` handling, and redaction against real results. Check that no secret appears in any output.
5. Freeze the pattern. Write `docs/ADDING_A_SERVICE.md` (step by step, based on what the trial taught). Note any change to `CLAUDE.md` conventions in `docs/DECISIONS.md`.

If the user did not grant standing authorization, ask again before each later real-account run. Phase 7 then relies on offline tests only.

---

## Phase 6: Excel reporter and IAM policy generator

### Excel reporter (`reporting/excel_tracker.py`, command `awsccr report-excel --run <run dir>`)
- Copy `data/source/AWS_Config_Review_Tracker_Master.xlsx` to a new file in the run directory. The master is never modified.
- On the Test Cases sheet add columns **Status** and **Affected Resources** after Remarks.
- Write both on each control's first row (the row recorded as `source_row` in the catalog), even when the control has several condition rows.
- Status mapping: `VULNERABLE` to Vulnerable, `NOT_VULNERABLE` to Not Vulnerable, `NOT_APPLICABLE` to Not Applicable, `MANUAL_REVIEW` to Manual Review, `ERROR` to Error. Checks not run stay blank. Log the two extra values as a decision.
- Affected Resources: vulnerable resource names, one per line, within Excel's cell limit (truncate with "+N more, see CSV").
- Verify the copy keeps formatting, column widths, and merged cells (compare against the master). If openpyxl loses anything, log it.
- Test with a synthetic run output.

### IAM audit policy generator (`awsccr gen-policy`)
- Build `iam-policy/readonly-audit-policy.json` from the operations recorded by the collectors (service plus operation). Map each to its IAM action (CamelCase of the operation, with an override table `iam-policy/action_overrides.yaml` for known mismatches, for example `s3:ListAllMyBuckets` for `list_buckets`).
- All actions must be read-only (`Get*`, `List*`, `Describe*` and similar). Fail if a mutating action appears.
- List unmapped operations in the command output. Regenerate the file whenever services are added.

Commit.

---

## Phase 7: Remaining services (autonomous)

Use `docs/ADDING_A_SERVICE.md`. Work service by service. Suggested order (most checks and highest value first): S3, RDS, VPC, CloudTrail, Lambda, EKS, ELB/ELBv2, CloudFront, KMS, API Gateway, then the rest in catalog order. Respect overlap owners from Phase 1.

For each service:
1. Read its catalog rows (remarks, automation, report, scope, owner).
2. Write the collector and one check module per catalog row, using shared owners for overlapping checks.
3. Write the tests (moto, or Stubber/fixtures where moto lacks the API).
4. Update `docs/PROGRESS.md`, regenerate the IAM policy, run the quality gates, and commit.
5. If standing authorization was granted in Phase 5, run the service against the trial profile and fix issues. Otherwise rely on tests.

You may run independent services in parallel using subagents, one service per subagent, provided each follows the same gates and none edits shared core files (propose core changes in `docs/DECISIONS.md` and apply them yourself afterwards).

Checks that truly cannot be automated get `MANUAL_REVIEW` with the evidence the API can provide, not a deferral. Defer (in `docs/DEFERRED.md`) only when the API gives no usable read access.

---

## Completion

Done when every non-retired catalog ID has a registered check or a reasoned entry in `docs/DEFERRED.md`, all quality gates pass, `awsccr validate` is clean, and `tests/test_catalog_coverage.py` is strict.

Write `docs/FINAL_REPORT.md`: what was built per service, the full list of decisions (linking `docs/DECISIONS.md`), deferred checks, known limitations, how to run a review end to end (config, run, Excel report), and the remaining tasks for the user: review `docs/DECISIONS.md` and `docs/CATALOG_REVIEW.md`, add CIS references from the official PDF, confirm the `TBD` severities. Then stop.
