# Adding a service

The pattern frozen after the Phase 5 trial run (EC2 and IAM against a real account). Follow it for every service in Phase 7. No central file is edited: a service is a folder.

## 0. New service or new check: get an ID from the tracker

The catalog is generated from the tracker (`data/source/AWS_Config_Review_Tracker_Master.xlsx`), so a check that is not in the tracker has no ID. Do not add catalog rows by hand: `build_catalog.py` marks any row it cannot match to the tracker as retired, `new_check.py` refuses IDs it cannot find, and the Excel reporter has no `source_row` to write to.

1. Add the test case to the tracker's Test Cases sheet: Service, Test Case, one Condition / Impact / Likelihood / Severity row per context, and Remarks. A remark containing "manual" makes the check manual, and "do not report" sets `report = false`. This edits the source tracker. The "never modified" rule is about the master copy that reports are written from.
2. New service only: in `scripts/build_catalog.py`, add the tracker service name to `SERVICE_PREFIX` (an unknown name fails the build). Add it to `GLOBAL_SERVICES` if it is account-global.
3. Update `EXPECTED_TEST_CASES` (and `EXPECTED_SERVICES` for a new service). Add `SCOPE_OVERRIDES`, `AUTOMATION_OVERRIDES` or an `OVERLAP_GROUPS` entry where one applies.
4. Run `.venv/bin/python scripts/build_catalog.py` and review the diff in `data/checks_catalog.csv` and `docs/CATALOG_REVIEW.md`. Expect only new IDs: existing IDs are matched by (service, title) and kept, and nothing should be retired. Renaming a test case in the tracker retires the old ID and issues a new one.

A new check for an existing service follows the same steps without step 2. The scaffolder reuses the existing collector, which you extend with the new API methods.

Services that span several boto3 clients (for example Bedrock: `bedrock`, `bedrock-agent`) need either one collector class per client in the service folder, or explicit `self.client(...)` calls. Log the choice in `docs/DECISIONS.md`.

## 1. Read the catalog rows

```bash
.venv/bin/awsccr list --service <prefix>
grep '^<PREFIX>-' data/checks_catalog.csv
```

For each check note: `scope` (global or regional), `automation` (automated, partial, manual), `report`, `owner_check_id` (overlap: reuse the owner's shared module instead of writing new logic), the rating rows (`TBD` means the reviewer chooses; the JSON carries `rating_options`), and the remarks, which often define the actual requirement.

## 2. Verify every API against botocore, not memory

```bash
.venv/bin/python -c "import boto3; c=boto3.client('<svc>', region_name='us-east-1'); \
m=c.meta.service_model; print(sorted(m.operation_names)); \
print(m.operation_model('<Op>').output_shape.members.keys())"
```

Check: the operation name, whether it paginates (`c.can_paginate('<method>')`), and the exact response field names. Only `Describe*`, `Get*`, `List*`, `Lookup*` and `Search*` operations are allowed (`core/aws_helpers.py READ_ONLY_PREFIXES`); data-returning reads such as `GetSecretValue` and `GetObject` are refused by `DATA_ACCESS_DENYLIST`. Do not add to the allow list without logging a decision.

## 3. Scaffold

```bash
.venv/bin/python scripts/new_check.py <CHECK-ID>
```

This creates (never overwrites) `src/awsccr/services/<slug>/{__init__,collector}.py`, `checks/<module_name>.py` and a skip-marked test. The slug is the lowercase catalog prefix; the module name comes from the catalog. The registry rejects a module whose name or folder does not match the catalog.

## 4. Collector (`services/<slug>/collector.py`)

- Subclass `Collector`, set `service` to the boto3 client name.
- One method per API result, each wrapped in `self.memo(key, ...)`, using `self.call` or `self.paginate(method, result_key, ...)`. Failures are cached and re-raised as typed `AwsCallError` subclasses, so parallel checks do not repeat a failing call.
- Per-resource calls take the resource as an argument and memoise on its ID.
- If a resource lives in another region than the collector (CloudTrail home region, S3 bucket region), call `aws_helpers.call(self.client(region=...), ...)` explicitly (see `services/ct/collector.py _home_call`).
- Re-filter client-side where the API filter is not trustworthy (EC2 snapshots and images are re-filtered on `OwnerId`).
- Global services: the collector is created with `global_home_region`; never take a region parameter.

## 5. Check (`services/<slug>/checks/<module_name>.py`)

- Subclass `Check`, set `id`. Override `scope` only if the catalog scope is wrong for the API, and log it.
- `run(ctx)`: `result = ctx.result()`, get data via `ctx.collector(<Collector>)`, add one `ctx.resource(...)` per evaluated resource with `compliant`, a one-line `reason`, and `details` (nested data goes to JSON only).
- Resource naming: `name` must be unique and readable in the Excel "Affected Resources" column. Use the Name tag (`shared/aws_resources.name_from_tags`) and fall back to the ID. Where names repeat by design (default security groups, one per VPC), add the qualifier (`shared/security_groups.display_name`).
- Thresholds come from `ctx.threshold(name, default)` (config/checks.yaml), never literals.
- Do not catch `AwsCallError` around the primary data: let it propagate so the runner records `ERROR`. Catch it only per resource (`ctx.record_error(result, exc)` and continue) or for evidence (`ctx.add_evidence`, which marks the evidence unavailable but never errors the check).
- No resources: add a `result.note(...)` and return; the aggregate is `NOT_APPLICABLE`. Missing data that the check needs (e.g. no root row in a report) is `missing_data` style: an error, never clean.
- Partial or manual checks: still evaluate what can be automated, attach evidence (`result.evidence[...]`), and add a note naming the manual step. The aggregate becomes `MANUAL_REVIEW` unless something is vulnerable.
- Reasons must be literally true. Trial lesson: "unused for over 90 days" was wrong for a credential created today; say "never used; created N days ago".
- Secrets: never put values in `reason`, `details` or evidence. Use `core/redact.py` (`scan_text`, `scan_mapping`) and store finding type, location and masked preview only. Mask key IDs (`services/iam/common.mask_key_id`).

## 6. Overlaps

If the catalog row has an `owner_check_id`, call the owner's shared module (`src/awsccr/shared/...`) rather than reimplementing. If you are writing the owner, put the reusable logic in `shared/` from the start and keep the check module thin.

## 7. Tests (`tests/services/<slug>/test_<module_name>.py`)

Every check needs four cases: vulnerable, not vulnerable, no resources (`NOT_APPLICABLE`), and error (`tests/helpers.deny` makes a collector method raise AccessDenied, expect `ERROR`). Use moto first; if moto lacks the API or returns wrong shapes, use a botocore `Stubber` or monkeypatch the collector method with fixture data, and note it in `docs/DECISIONS.md`. Use `tests/helpers.run_check(check, session, region)`; global checks pass `region=None`. Fake account IDs only (`123456789012`). Age data with the `advance` fixture (patches `core.clock.now`) rather than real sleeps.

Known moto gaps so far: EC2 `OwnerIds=self` ignored, `DisableApiTermination` at launch ignored, a few EC2 account-level settings unimplemented (stubbed in `tests/services/ec2/conftest.py`); IAM managed policies not preloaded (create a local `AdministratorAccess`), no credential report root row, no `ListAnalyzers`; CloudTrail returns empty event selectors (D-033).

## 8. Gates and records

```bash
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy && .venv/bin/pytest -q
.venv/bin/awsccr validate
```

Regenerate the audit policy (a test fails if it is stale) and add any IAM action that differs from the API name to `iam-policy/action_overrides.yaml`:

```bash
.venv/bin/awsccr gen-policy
```

Regenerate the "Steps to reproduce" commands and check them against the installed AWS CLI (a test fails if the file is stale). If the AWS CLI service name differs from the boto3 name, add it to `CLI_SERVICE` in `src/awsccr/agents/repro.py`. For a global service, add it to `GLOBAL_CLI` as well:

```bash
.venv/bin/python scripts/build_repro.py && .venv/bin/python scripts/check_repro_cli.py
```

Then update `docs/PROGRESS.md` (one row per check), log decisions in `docs/DECISIONS.md`, and commit the service on its own (`git commit -m "Phase 7: <Service> checks (<IDs>)"`). Never push.

## 9. Optional real-account check

With standing authorization (Phase 5), run the new service against the confirmed profile and read every output file:

```bash
.venv/bin/awsccr run --profile <profile> --service <prefix> --regions <region> --client trial
```

Look for: unreadable or duplicate resource names, reasons that are not literally true, unexpected `ERROR` (missing permission vs. real bug), and any secret-looking value in `output/`. Output stays in `output/` (gitignored).
