"""Scaffold a check module and its test from a catalog row.

Usage: python scripts/new_check.py EC2-04

Creates (never overwrites):
  src/awsccr/services/<slug>/__init__.py, checks/__init__.py, collector.py
  src/awsccr/services/<slug>/checks/<module_name>.py
  tests/services/<slug>/test_<module_name>.py
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from awsccr.core.catalog import CatalogEntry, load_catalog  # noqa: E402

CHECK_TEMPLATE = '''"""{check_id}: {title_doc}"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.{slug}.collector import {collector}


class {cls}(Check):
    id = "{check_id}"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        collector = ctx.collector({collector})
        raise NotImplementedError(collector)
        return result
'''

COLLECTOR_TEMPLATE = '''"""{service} API access. All boto3 calls for the service live here."""

from __future__ import annotations

from awsccr.core.collector import Collector


class {collector}(Collector):
    service = "{boto_service}"
'''

TEST_TEMPLATE = '''"""Tests for {check_id} {title_doc}"""

from __future__ import annotations

import pytest


@pytest.mark.skip(reason="scaffolded: implement")
def test_vulnerable() -> None: ...


@pytest.mark.skip(reason="scaffolded: implement")
def test_not_vulnerable() -> None: ...


@pytest.mark.skip(reason="scaffolded: implement")
def test_no_resources() -> None: ...


@pytest.mark.skip(reason="scaffolded: implement")
def test_access_denied() -> None: ...
'''


def class_name(module_name: str) -> str:
    return "".join(part.capitalize() for part in module_name.split("_"))


def collector_name(slug: str) -> str:
    return f"{slug.capitalize()}Collector"


def write_new(path: Path, text: str, created: list[Path]) -> None:
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    created.append(path)


def scaffold(entry: CatalogEntry, boto_service: str, root: Path = REPO_ROOT) -> list[Path]:
    slug = entry.service_slug
    svc_dir = root / "src" / "awsccr" / "services" / slug
    check_path = svc_dir / "checks" / f"{entry.module_name}.py"
    if check_path.exists():
        raise FileExistsError(f"{check_path} already exists")
    created: list[Path] = []
    fmt = {
        "check_id": entry.check_id,
        "title_doc": entry.title.strip().replace('"', "'"),
        "slug": slug,
        "service": entry.service,
        "cls": class_name(entry.module_name),
        "collector": collector_name(slug),
        "boto_service": boto_service,
    }
    write_new(svc_dir / "__init__.py", "", created)
    write_new(svc_dir / "checks" / "__init__.py", "", created)
    write_new(svc_dir / "collector.py", COLLECTOR_TEMPLATE.format(**fmt), created)
    write_new(check_path, CHECK_TEMPLATE.format(**fmt), created)
    test_dir = root / "tests" / "services" / slug
    write_new(test_dir / f"test_{entry.module_name}.py", TEST_TEMPLATE.format(**fmt), created)
    return created


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scaffold a check from its catalog row")
    parser.add_argument("check_id")
    parser.add_argument(
        "--boto-service", help="boto3 client name for a new collector (default: service slug)"
    )
    args = parser.parse_args(argv)
    catalog = load_catalog()
    if args.check_id not in catalog:
        print(f"error: {args.check_id} is not in data/checks_catalog.csv", file=sys.stderr)
        return 2
    entry = catalog.get(args.check_id)
    if entry.retired:
        print(f"error: {args.check_id} is retired", file=sys.stderr)
        return 2
    created = scaffold(entry, args.boto_service or entry.service_slug)
    for path in created:
        print(f"created {path.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
