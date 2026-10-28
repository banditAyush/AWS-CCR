"""Check every command in data/repro_commands.yaml against the installed AWS CLI, offline.

Usage: python scripts/check_repro_cli.py

For each distinct `aws <service> <operation>`, runs `--generate-cli-skeleton input`, which
validates the service and operation names locally (no AWS call), and checks every flag in
the command is a parameter of that operation. Run after regenerating the catalog (D-067).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml
from botocore import xform_name

REPO_ROOT = Path(__file__).resolve().parent.parent
CATALOG = REPO_ROOT / "data" / "repro_commands.yaml"
SKIP_FLAGS = {"region", "profile"}
REQUIRED_RE = re.compile(r"the following arguments are required")


def commands() -> dict[tuple[str, str], set[str]]:
    data = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    ops: dict[tuple[str, str], set[str]] = {}
    for section in ("generated", "overrides"):
        for cmds in (data.get(section) or {}).values():
            for cmd in cmds:
                parts = cmd.split()
                if parts[1:3] == ["s3", "ls"]:
                    continue
                flags = re.findall(r"--([a-z0-9-]+)", cmd)
                ops.setdefault((parts[1], parts[2]), set()).update(flags)
    return ops


def check(key: tuple[str, str], flags: set[str]) -> str | None:
    service, operation = key
    proc = subprocess.run(  # noqa: S603 (fixed argv from the catalog)
        ["aws", service, operation, "--generate-cli-skeleton", "input"],  # noqa: S607
        capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
        env=dict(os.environ, AWS_PAGER=""), check=False,
    )  # fmt: skip
    if proc.returncode != 0:
        if REQUIRED_RE.search(proc.stderr):  # CLI customisations demand a flag first
            return None
        return "not a valid AWS CLI command: " + (proc.stderr.strip().splitlines() or ["?"])[0]
    members = {xform_name(k, "-") for k in json.loads(proc.stdout or "{}")}
    unknown = sorted(f for f in flags - SKIP_FLAGS if f not in members)
    return f"unknown flags: {', '.join(unknown)}" if unknown else None


def main() -> int:
    if shutil.which("aws") is None:
        print("the AWS CLI is not installed")
        return 2
    ops = commands()
    with ThreadPoolExecutor(8) as pool:
        results = dict(zip(ops, pool.map(lambda k: check(k, ops[k]), ops), strict=True))
    problems = {k: v for k, v in results.items() if v}
    for (service, operation), problem in sorted(problems.items()):
        print(f"aws {service} {operation}: {problem}")
    print(f"{len(ops)} service/operation pairs checked, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
