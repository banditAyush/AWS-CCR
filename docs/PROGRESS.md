# Progress

## Phases

| Phase | Status |
|---|---|
| 1 Scaffold and catalog | done |
| 2 Core framework | todo |
| 3 EC2 | todo |
| 4 IAM | todo |
| 5 Real-account trial run (stop and ask) | todo |
| 6 Excel reporter and IAM policy generator | todo |
| 7 Remaining services | todo |

## Checks

(Per-check table starts in Phase 3.)

| check_id | module | status | tests | notes |
|---|---|---|---|---|

## Last session summary

- Python 3.12.15 provisioned repo-locally (`.tools/`, via uv) and `.venv` created on it; all runtime and dev dependencies installed (D-001).
- Phase 1 complete: skeleton, `pyproject.toml`, configs, README, `.gitignore`, pre-commit (proven to block a planted access key and account ID).
- `scripts/build_catalog.py` builds `data/checks_catalog.csv`: 174 checks, 43 services (matches expectation), idempotent; `docs/CATALOG_REVIEW.md` generated.
- Decisions D-001 to D-016 logged.

## Next action

Phase 2: build `src/awsccr/core/` starting with `models.py` and `catalog.py`.
