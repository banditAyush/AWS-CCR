"""Regenerate data/repro_commands.yaml (read-only AWS CLI commands per check).

Usage: python scripts/build_repro.py

The ``generated`` section is rebuilt from the code; the ``overrides`` section is kept
as written. Run after adding or changing checks (a test fails when the file is stale).
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from awsccr.agents.repro import REPRO_PATH, build_catalog  # noqa: E402

HEADER = """\
# Read-only AWS CLI commands for "Steps to reproduce", per check (D-060).
# `generated` is rebuilt by scripts/build_repro.py from the code (do not edit);
# put hand-written commands under `overrides` (they replace the generated list).
# Placeholders: {profile}, {region} and the operation's required parameters.
"""


def render(overrides: dict[str, list[str]]) -> str:
    body = {"generated": build_catalog(), "overrides": overrides}
    return HEADER + yaml.safe_dump(body, sort_keys=True, width=200)


def main() -> int:
    current = yaml.safe_load(REPRO_PATH.read_text(encoding="utf-8")) if REPRO_PATH.is_file() else {}
    REPRO_PATH.write_text(render((current or {}).get("overrides") or {}), encoding="utf-8")
    print(f"wrote {REPRO_PATH.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
