# Progress

## Phases

| Phase | Status |
|---|---|
| 1 Scaffold and catalog | done |
| 2 Core framework | done |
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

- Phase 1 done (commit 5587aef): catalog of 174 checks / 43 services, pre-commit, tooling.
- Phase 2 done: `core/` (models, status aggregation, catalog, config, session, aws_helpers with read-only guard and operation recorder, collector base with thread-safe memo, base_check/CheckContext, registry, runner), `core/redact.py`, `rating/`, `reporting/` (JSON, CSV, summary), CLI (`run`, `list`, `validate`), `scripts/new_check.py`.
- 80 tests passing; ruff, format, mypy clean. Decisions D-017 to D-025 logged.

## Next action

Phase 3: EC2. Create `services/ec2/collector.py` and `shared/security_groups.py`, then the 11 check modules EC2-01..EC2-11 with tests.
