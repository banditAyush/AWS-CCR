# aws-ccr

Automated, read-only AWS configuration review for client engagements. Checks
are generated from the review tracker (`data/source/`) into
`data/checks_catalog.csv`, and each check produces JSON and CSV evidence of
all evaluated and vulnerable resources.

## Setup

Python 3.12 is required. In this repo it is provisioned locally (see
`docs/DECISIONS.md` D-001); with any Python 3.12 available:

```sh
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pre-commit install
```

## Run a client engagement (web UI)

```sh
.venv/bin/awsccr serve            # http://127.0.0.1:8080 (localhost only)
```

1. **Engagements:** create one folder per client under `~/engagements/`.
2. **Access:** connect with a read-only profile, role or temporary keys, then confirm
   the account.
3. **Scope** and **Run:** choose regions and services. The scan is written to `runs/`,
   then pseudonymised and verified into `masked/`.
4. **Results:** dashboard and per-check evidence; the Excel tracker is on Downloads.
   **Download everything** there zips the logs, reports, inventory, internet exposed
   resources and attack chain resources for the latest scan (real identifiers).
5. **AI review:** triage, draft findings and QA on masked data only, with Claude Code from
   the **Agent team** card or in a terminal (`cd <folder> && claude`), or with any model
   backend (local or cloud). You approve every decision.
6. **Final report:** capture proof-of-concept evidence (read-only AWS CLI output), then
   export the findings with real identifiers to `exports/`.

The full procedure, including what to agree with the client and the Claude data
settings, is in [docs/ENGAGEMENT_GUIDE.md](docs/ENGAGEMENT_GUIDE.md). Every command is
listed on one page in [docs/COMMANDS.md](docs/COMMANDS.md).

## Command line

```sh
.venv/bin/awsccr whoami --profile <profile>                              # confirm the account first
.venv/bin/awsccr engagement new ~/engagements/acme --client "Acme"
.venv/bin/awsccr run --engagement ~/engagements/acme --profile <profile> --regions ap-south-1
.venv/bin/awsccr mask --engagement ~/engagements/acme                    # needed after a CLI scan
.venv/bin/awsccr report-excel --run <run-dir>                            # filled copy of the tracker
.venv/bin/awsccr gen-policy                                              # refresh the read-only IAM policy
.venv/bin/awsccr secrets-sweep --engagement ~/engagements/acme --profile <profile> --regions ap-south-1  # raw extract for regex (D-105)
```

Without an engagement, `awsccr run --client acme --profile <profile>` writes to
`output/<client>/<timestamp>/` (gitignored). The client's audit role needs only the actions
in `iam-policy/readonly-audit-policy.json`; every AWS call aws-ccr makes is read-only.

## Catalog

```sh
.venv/bin/python scripts/build_catalog.py   # regenerates data/checks_catalog.csv and docs/CATALOG_REVIEW.md
```

IDs are stable and never reused.

## More

- `docs/ENGAGEMENT_GUIDE.md`: running an engagement end to end.
- `docs/COMMANDS.md`: command quick reference.
- `docs/ADDING_A_SERVICE.md`: adding checks and services.
- `CLAUDE.md`: conventions and hard rules.
- `docs/PLAN.md`: approved design. `docs/RUNBOOK.md`: build phases.
- `docs/PROGRESS.md`, `docs/DECISIONS.md`, `docs/DEFERRED.md`: build state.
