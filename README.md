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

## Usage

```sh
cp config/settings.example.yaml config/settings.yaml   # edit; gitignored
.venv/bin/awsccr list
.venv/bin/awsccr run --client acme --config config/settings.yaml
```

Output goes to `output/<client>/<timestamp>/` (gitignored).

## Catalog

```sh
.venv/bin/python scripts/build_catalog.py   # regenerates data/checks_catalog.csv and docs/CATALOG_REVIEW.md
```

IDs are stable and never reused.

## More

- `CLAUDE.md`: conventions and hard rules.
- `docs/PLAN.md`: approved design. `docs/RUNBOOK.md`: build phases.
- `docs/PROGRESS.md`, `docs/DECISIONS.md`, `docs/DEFERRED.md`: build state.
