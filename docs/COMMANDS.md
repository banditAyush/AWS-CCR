# Command quick reference

Every aws-ccr command on one page. Run from the repo root with `.venv/bin/awsccr`, or
put `.venv/bin` on your `PATH`. `<folder>` is an engagement folder such as
`~/engagements/acme-2026-11`. For the end-to-end procedure, see
[ENGAGEMENT_GUIDE.md](ENGAGEMENT_GUIDE.md).

AWS calls are always read-only. Commands marked **AWS** call the account; all others
work on local files only.

## Daily use

| Command | What it does |
|---|---|
| `awsccr serve` | Start the web UI at http://127.0.0.1:8080 (engagements in `~/engagements`) |
| `awsccr serve --engagements <dir> --port 8081` | Use another engagements folder or port |
| `awsccr engagement new <folder> --client "Acme" [--notes "..."]` | Create an empty engagement folder |
| `awsccr engagement show <folder>` | Show an engagement and its scans |
| `awsccr whoami --profile <profile>` | **AWS.** Show which account and identity a profile resolves to |

## Scanning

| Command | What it does |
|---|---|
| `awsccr run --engagement <folder> --profile <profile> --regions ap-south-1` | **AWS.** Scan into the engagement's `runs/` |
| `awsccr run ... --regions all` | Every enabled region (regional checks only) |
| `awsccr run ... --service iam --service s3` | Only these services (name, prefix or slug; repeatable) |
| `awsccr run ... --check IAM-04 --check S3-03` | Only these checks (ID or module name; repeatable) |
| `awsccr run --client acme --profile <profile>` | Scan outside an engagement into `output/acme/<time>/` |
| `awsccr run ... --context <file> --mutelist <file>` | Optional client context and accepted-risk files (default: the engagement's `context.yaml` / `mutelist.yaml` if present) |
| `awsccr run --config <settings.yaml> ...` | **AWS.** Targets from a settings file, including `organization:` targets (every active member account; see `config/settings.example.yaml`). Exits 1 if any account could not be scanned |
| `awsccr diff --engagement <folder> [--masked]` | Retest: compare the latest scan with the previous one; writes `diff.json`, `diff.csv`, `retest.md` to `work/diffs/` |
| `awsccr diff --base <run> --head <run> [--out <dir>] [--force]` | Compare any two run directories |
| `awsccr mask --engagement <folder>` | Pseudonymise the latest scan into `masked/` and verify it. The UI does this automatically; a CLI scan needs it |
| `awsccr report-excel --run <run-dir> [--force]` | Fill a copy of the review tracker from a scan (the master tracker is never changed) |
| `awsccr report-html --run <run-dir> [--out <file>] [--title <t>] [--force]` | Self-contained HTML executive report (print to PDF from the browser); real identifiers |
| `awsccr report-html --engagement <folder>` | Same, from the latest scan into `exports/executive_report_<time>.html` |
| `awsccr list [--service ec2]` | List catalog checks and whether each is implemented |
| `awsccr validate --strict` | Check the catalog matches the registered checks |

## AI review: structured mode (any model)

All take `--engagement <folder>`, or run them inside the folder.

| Command | What it does |
|---|---|
| `awsccr ai backends` | List models in `backends.yaml`: local or cloud, allowed or not, key set or not |
| `awsccr ai allow <name>` | Allow a cloud model for this client (only after the client agrees) |
| `awsccr ai allow <name> --revoke` | Withdraw that permission |
| `awsccr ai run --stage triage [--backend ollama]` | Triage vulnerable and manual-review checks not yet triaged |
| `awsccr ai run --stage write` | Draft findings for approved, confirmed items |
| `awsccr ai run --stage qa` | QA every drafted finding into `work/qa.json` |
| `awsccr ai run ... --checks IAM-04,S3-03 [--redo]` | Only these checks; `--redo` replaces existing output |

API keys are read only from the environment variable a backend names (for example
`export GEMINI_API_KEY=...`); they are never stored in files.

## AI review: agentic mode (Claude Code)

| Command | What it does |
|---|---|
| `awsccr agent --engagement <folder> init` | Set up the agent team (CLAUDE.md, subagents, guardrails, `./ccr`) in the folder. Same as **Set up agent team** in the UI |
| `cd <folder> && claude` | Start Claude Code on your Pro login with the team and guardrails loaded |
| UI: **AI review, then Agent team** | Same team from the page, no terminal, with stricter limits. Needs `claude auth login` once and **Allow** on `claude-code` |

Inside the engagement folder, the agents (and you) use `./ccr`. It reads masked data only:

| Command | What it does |
|---|---|
| `./ccr status` | Status counts and a per-service table for the latest masked scan |
| `./ccr checks [--status VULNERABLE] [--service IAM]` | List checks, optionally filtered |
| `./ccr show <ID> [--all]` | One check as JSON: masked resources, reasons, rating options, evidence (`--all` adds compliant resources) |
| `./ccr repro <ID> [--resource <token>] [--region <r>]` | Read-only AWS CLI commands for "Steps to reproduce", filled for one resource |
| `./ccr validate-work` | Check agent outputs in `work/` and `report/` (schemas, impacts, commands, leaks) |
| `./ccr render-report` | Write the masked `report/findings.md` |
| `./ccr rerun --checks ID,ID` | **AWS.** Re-run checks with the scope you confirmed in the UI (refused for pasted keys or MFA) |
| `./ccr init` | Re-render the agent team (same as `awsccr agent init`) |

## Evidence and export

| Command | What it does |
|---|---|
| `awsccr evidence --engagement <folder> --profile <profile> --account-id <id>` | **AWS.** Run every finding step's read-only command and keep the redacted output in `runs/evidence/<time>/`. Same as **Capture evidence** in the UI |
| `awsccr unmask --engagement <folder> <folder>/report [--out <dest>]` | Copy masked files with real identifiers restored (default: into `exports/`) |
| UI: **AI review, then Final report, then Export** | Validate, then write `exports/findings_<time>.md` and `.zip` with real identifiers and evidence |

## Maintenance (repo)

| Command | What it does |
|---|---|
| `awsccr gen-policy [--check]` | Regenerate `iam-policy/readonly-audit-policy.json`; `--check` fails if it is stale |
| `python scripts/build_catalog.py` | Rebuild `data/checks_catalog.csv` from the tracker (IDs are never renumbered) |
| `python scripts/new_check.py EC2-04` | Scaffold a check module and its test from a catalog row |
| `python scripts/build_repro.py` | Regenerate `data/repro_commands.yaml` (keeps the `overrides` section) |
| `python scripts/check_repro_cli.py` | Check every repro command against the installed AWS CLI, offline |
| `.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy && .venv/bin/pytest -n auto` | All gates before a commit |

## Environment variables

| Variable | Effect |
|---|---|
| `AWSCCR_ENGAGEMENTS` | Default engagements folder for `awsccr serve` (default `~/engagements`) |
| `AWSCCR_GIT_COMMIT` | Commit recorded in scan provenance; overrides `git` when set (the container build sets it) |
| `AWSCCR_COMMAND_LOG` | Folder for `command_log.jsonl` when a command names no engagement (default `output/`; D-084) |
| `AWSCCR_CATALOG` | Path to another catalog CSV instead of `data/checks_catalog.csv` (testing) |
| `<NAME>_API_KEY` (per `backends.yaml`) | API key for a cloud or self-hosted model backend |
