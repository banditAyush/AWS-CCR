# CLAUDE.md

Private template repo for automated AWS configuration reviews for clients (owner is a cloud security consultant). Python 3.12, boto3, pip. Reference material: the review tracker Excel (`data/source/`) and CIS benchmarks.

## Start here (every session)
1. Read `docs/RUNBOOK.md`. It is the master task file and says what to build, in what order, and when to stop.
2. Read `docs/PLAN.md` (approved design and decisions).
3. If `docs/PROGRESS.md` exists, read it and continue from its "Next action". If it does not exist, begin at Phase 1 of the runbook.
4. Work autonomously through the runbook. If the user says "continue", resume from `docs/PROGRESS.md`.

## Working agreements
- **Decide, log, continue.** Where the docs do not specify something, choose the most conservative interpretation (flag more, never less), implement it, and log it in `docs/DECISIONS.md`. Do not stop to ask. The user reviews decisions in one batch at the end.
- **Stop and ask only** for the reasons listed in section 2 of the runbook (first real AWS call, missing required input, destructive or out-of-repo actions, a change to an approved plan decision that blocks progress).
- **Do not silently change the plan.** If a decision in `docs/PLAN.md` must change, record the proposal in `docs/DECISIONS.md`.
- **Commit locally** at the end of each phase (and after each service in Phase 7). Never push.
- Use a virtual environment (`python3.12 -m venv .venv`). Install with `pip install -e ".[dev]"`.
- Before marking any task done run `ruff check`, `ruff format --check`, `mypy`, and `pytest`. Do not claim something works without running it. But if you have not made changes to the code like changes made only in docs, README.md or something like that, skip running `pytest`. Always ask before running `pytest`.
- **Never call AWS before Phase 5**, and only with the profile the user names and confirms there. All AWS calls are read-only.
- Keep `docs/PROGRESS.md` current after every task so any session can resume.

## Hard rules
- Never commit client data, credentials, AWS keys, or real account IDs. `output/` and real config files are gitignored. Pre-commit must pass.
- Checks are read-only. Never call a mutating AWS API (create, delete, put, update, modify, attach, start, stop, terminate).
- A failed call (AccessDenied, throttling, service not enabled in region) must produce `ERROR` or `NOT_APPLICABLE`. Never return an empty result that reads as "clean".
- Never write secret values into any output file. Evidence stores finding type, location, and a masked preview only. The one exception is the manual secrets sweep, which writes raw values only to the quarantined `<engagement>/secrets/` folder (D-105). That folder is never zipped, masked, served, shown in the UI or readable by agents.
- Check IDs come from `data/checks_catalog.csv`. Never renumber or reuse an ID, even if a check is removed (mark it retired).
- The master Excel tracker is never modified. Reports are written to a copy.

## Architecture
- `src/awsccr/core/`: models, base check, registry, session, runner. No service-specific code.
- `src/awsccr/services/<service>/collector.py`: all boto3 calls for that service through the shared call/paginate wrappers, cached per account and region.
- `src/awsccr/services/<service>/checks/<check_name>.py`: one check per file. Pure logic over collector data. No direct boto3 calls inside checks.
- `src/awsccr/shared/`: logic reused by overlapping checks. Each overlap has one owning module; other services reference it.
- Check metadata (title, rating rows, remarks, CIS reference, flags) comes from the catalog, never hardcoded in check code.
- Checks self-register. Adding a service means adding a folder, with no central file edited.

## Check contract
- Subclass `Check`, set `id`, implement `run(ctx) -> CheckResult`.
- `CheckResult` carries all resources evaluated and the vulnerable subset.
- Check statuses: `VULNERABLE | NOT_VULNERABLE | NOT_APPLICABLE | MANUAL_REVIEW | ERROR`. Resource level: compliant yes/no.
- Manual or partial checks return `MANUAL_REVIEW` with the collected evidence attached.
- Checks with `report = false` in the catalog (DO NOT REPORT) still run, and their output is flagged `report: false`.

## Scope
- Scope is `global | regional`, defaulting from the service but overridable per check (for example IAM is global, but IAM Access Analyzer is regional). Global checks run once per account and never take a region parameter on the CLI. Any region needed internally for the API endpoint comes from `global_home_region`.
- S3: global listing, regional per bucket. The S3 module resolves each bucket's region internally.
- Accounts: named profiles by default. Assume-role (ExternalID, MFA) and all-enabled-regions are supported but optional.

## Severity
- A check with a single rating, or identical ratings across all rows: apply it.
- A check whose rating rows differ by context: severity = `TBD`, and the JSON includes `rating_options` (condition, impact, likelihood, severity for each row) so the reviewer chooses.

## Output
- `output/<client>/<timestamp>/<service>/<check_name>/` containing `all_resources.json`, `all_resources.csv`, `vulnerable_resources.json`, `vulnerable_resources.csv`. Plus `summary.json` and `summary.csv` at the run level.
- JSON has full detail. CSV is flat; nested fields stay in JSON only.
- CSV columns (both CSVs): `check_id, check_title, service, resource_type, resource_name, resource_id, resource_arn, account_id, region, status, severity, reason`

## Excel reporter
- Reads a run's output, copies the master tracker to a new file, and adds **Status** and **Affected Resources** columns to the Test Cases sheet.
- Values go on the control's first row (the row with the S. No. and test case), even when the control has several condition rows.

## Testing
- Every check needs a moto- or fixture-based test covering vulnerable, not vulnerable, no resources, and error cases.
- Use obviously fake account IDs (e.g. `123456789012`) in tests only.
